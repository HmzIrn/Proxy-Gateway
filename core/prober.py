"""Async direct-vs-proxy probing and blocking classification.

The prober measures a host twice: once on the native path (direct) and once
through the local sing-box ``mixed`` inbound at ``127.0.0.1:1081`` which is
forced out through the VM (DECISIONS D4).  A host is only treated as blocked
when the direct path fails *and* the proxy path succeeds, so a dead VM or a
broken local proxy can never mark the whole internet as blocked.

Success follows DECISIONS D13: the TLS handshake must complete **and** at least
one byte must be read; the direct timeout is 8 s (raised from 2.5 s after
live Campus-WiFi evidence: reachable hosts occasionally took 2-6 s under WiFi load
and were falsely learned as `sni-drop`; blocked flows hang forever).

Transport is injectable (:class:`ProbeTransport`) so tests are fully offline.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import ssl
import struct
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable, Iterable, Protocol, Sequence

from core.contracts import DomainRecord, Method, ProbeResult, Store, Verdict

logger = logging.getLogger(__name__)

DIRECT_TIMEOUT_S = 8.0
CLOSE_TIMEOUT_S = 0.5
PROXY_TIMEOUT_S = 4.0
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 1081
MAX_CONCURRENCY = 8

VALID_VERDICTS = {"ok", "timeout", "reset", "dns_bad", "tls_error", "unreachable"}
_VALID_METHODS = {"clean", "ip-blackhole", "dns-poisoned", "sni-reset", "sni-drop", "unknown"}


@dataclass(frozen=True)
class ProbeOutcome:
    """Low-level result of one probe attempt."""

    verdict: Verdict
    rtt_ms: int | None = None
    resolved_ips: tuple[str, ...] = ()


class ProbeTransport(Protocol):
    """Injectable transport used by :class:`Prober`."""

    async def probe_direct(self, host: str) -> ProbeOutcome: ...

    async def probe_proxy(self, host: str) -> ProbeOutcome: ...


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def normalize_host(host: str) -> str:
    """Lower-case, strip a trailing dot and an optional ``:port`` suffix."""

    value = (host or "").strip().lower()
    if value.startswith("[") and "]" in value:
        value = value[1 : value.index("]")]
    elif value.count(":") == 1:
        name, _, port = value.rpartition(":")
        if port.isdigit():
            value = name
    return value.rstrip(".")


def _remaining(deadline: float) -> float:
    return max(deadline - asyncio.get_running_loop().time(), 0.0)


async def _close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
    except Exception:
        pass
    try:
        # On a blocked/blackholed peer ``wait_closed`` can hang for the OS TCP
        # timeout (tens of seconds) while the TLS shutdown waits for a reply.
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT_S)
    except Exception:
        # Timeout (wait_closed hanging on a blackholed peer), OS/SSL errors,
        # or a cancelled wait: make sure the socket is really torn down.
        transport = getattr(writer, "transport", None)
        abort = getattr(transport, "abort", None)
        if callable(abort):
            try:
                abort()
            except Exception:
                pass


async def _tls_handshake_and_read(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    deadline: float,
) -> tuple[Verdict, int | None]:
    """Upgrade to TLS, send a minimal GET and require >= 1 byte back."""

    loop = asyncio.get_running_loop()
    started = loop.time()
    context = ssl.create_default_context()
    try:
        await asyncio.wait_for(
            writer.start_tls(context, server_hostname=host), _remaining(deadline)
        )
    except asyncio.TimeoutError:
        return "timeout", None
    except ssl.SSLError:
        return "tls_error", None
    except ConnectionResetError:
        return "reset", None
    except OSError:
        return "reset", None

    request = (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("idna")
    )
    try:
        writer.write(request)
        await asyncio.wait_for(writer.drain(), _remaining(deadline))
        data = await asyncio.wait_for(reader.read(1), _remaining(deadline))
    except asyncio.TimeoutError:
        return "timeout", None
    except ConnectionResetError:
        return "reset", None
    except (ssl.SSLError, OSError):
        return "reset", None

    if not data:
        # Clean EOF before a single byte is not a working destination.
        return "reset", None
    return "ok", int((loop.time() - started) * 1000)


# ---------------------------------------------------------------------------
# Production transport
# ---------------------------------------------------------------------------


class DefaultProbeTransport:
    """Real network transport: direct TLS and SOCKS5-through-the-tunnel TLS.

    Direct probes resolve with the system resolver and connect straight to the
    first few addresses.  Proxy probes perform a minimal, no-auth SOCKS5
    handshake (CONNECT by hostname, so the tunnel resolves the name) and then
    upgrade the same stream to TLS with ``server_hostname=host``.
    """

    def __init__(
        self,
        proxy_host: str = PROXY_HOST,
        proxy_port: int = PROXY_PORT,
        *,
        direct_timeout: float = DIRECT_TIMEOUT_S,
        proxy_timeout: float = PROXY_TIMEOUT_S,
    ) -> None:
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.direct_timeout = direct_timeout
        self.proxy_timeout = proxy_timeout

    async def probe_direct(self, host: str) -> ProbeOutcome:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.direct_timeout
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(
                    host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM
                ),
                self.direct_timeout,
            )
        except asyncio.TimeoutError:
            return ProbeOutcome("dns_bad")
        except (socket.gaierror, OSError):
            return ProbeOutcome("dns_bad")

        ips = tuple(dict.fromkeys(info[4][0] for info in infos if info[4]))
        if not ips:
            return ProbeOutcome("dns_bad")

        last: Verdict = "unreachable"
        for ip in ips[:3]:
            remaining = _remaining(deadline)
            if remaining <= 0:
                last = "timeout"
                break
            writer: asyncio.StreamWriter | None = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, 443), remaining
                )
            except asyncio.TimeoutError:
                last = "unreachable"
                break
            except ConnectionResetError:
                last = "reset"
                continue
            except OSError:
                last = "unreachable"
                continue

            try:
                verdict, rtt = await _tls_handshake_and_read(reader, writer, host, deadline)
            finally:
                await _close_writer(writer)

            if verdict == "ok":
                return ProbeOutcome("ok", rtt, ips)
            last = verdict
            if verdict in ("timeout", "reset", "tls_error"):
                break
        return ProbeOutcome(last, None, ips)

    async def probe_proxy(self, host: str) -> ProbeOutcome:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.proxy_timeout
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.proxy_host, self.proxy_port),
                _remaining(deadline),
            )
        except asyncio.TimeoutError:
            return ProbeOutcome("timeout")
        except OSError:
            return ProbeOutcome("unreachable")

        try:
            verdict = await self._socks5_connect(reader, writer, host, deadline)
            if verdict != "ok":
                return ProbeOutcome(verdict)
            verdict, rtt = await _tls_handshake_and_read(reader, writer, host, deadline)
            return ProbeOutcome(verdict, rtt)
        finally:
            await _close_writer(writer)

    async def _socks5_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        deadline: float,
    ) -> Verdict:
        try:
            writer.write(b"\x05\x01\x00")  # version 5, one method, no auth
            await asyncio.wait_for(writer.drain(), _remaining(deadline))
            greeting = await asyncio.wait_for(reader.readexactly(2), _remaining(deadline))
            if greeting[0] != 5 or greeting[1] != 0:
                return "unreachable"

            host_bytes = host.encode("idna")
            if not host_bytes or len(host_bytes) > 255:
                return "dns_bad"
            request = (
                b"\x05\x01\x00\x03"
                + bytes([len(host_bytes)])
                + host_bytes
                + struct.pack("!H", 443)
            )
            writer.write(request)
            await asyncio.wait_for(writer.drain(), _remaining(deadline))

            head = await asyncio.wait_for(reader.readexactly(4), _remaining(deadline))
            if head[0] != 5 or head[1] != 0:
                return "unreachable"
            atyp = head[3]
            if atyp == 0x01:
                await asyncio.wait_for(reader.readexactly(4 + 2), _remaining(deadline))
            elif atyp == 0x03:
                length = await asyncio.wait_for(
                    reader.readexactly(1), _remaining(deadline)
                )
                await asyncio.wait_for(
                    reader.readexactly(length[0] + 2), _remaining(deadline)
                )
            elif atyp == 0x04:
                await asyncio.wait_for(reader.readexactly(16 + 2), _remaining(deadline))
            else:
                return "unreachable"
            return "ok"
        except asyncio.TimeoutError:
            return "timeout"
        except (ConnectionResetError, ssl.SSLError, OSError, asyncio.IncompleteReadError):
            return "reset"


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def classify(
    direct: Verdict,
    proxy: Verdict,
    resolved_direct: Sequence[str] = (),
    resolved_proxy: Sequence[str] = (),
) -> Method:
    """Map ``(direct, proxy)`` verdicts to a blocking :data:`Method`.

    * direct ok                      -> ``clean``
    * proxy failed too               -> ``unknown`` (caller keeps last decision)
    * both resolved, answers differ  -> ``dns-poisoned``
    * direct DNS failure             -> ``dns-poisoned``
    * direct reset                   -> ``sni-reset``
    * direct timeout / TLS error     -> ``sni-drop`` (Campus-WiFi behaviour)
    * direct TCP unreachable/refused -> ``ip-blackhole``
    """

    if direct == "ok":
        return "clean"
    if proxy != "ok":
        return "unknown"
    if resolved_direct and resolved_proxy:
        if set(resolved_direct).isdisjoint(resolved_proxy):
            return "dns-poisoned"
    if direct == "dns_bad":
        return "dns-poisoned"
    if direct == "reset":
        return "sni-reset"
    if direct in ("timeout", "tls_error"):
        return "sni-drop"
    if direct == "unreachable":
        return "ip-blackhole"
    return "unknown"


# ---------------------------------------------------------------------------
# Prober
# ---------------------------------------------------------------------------


class Prober:
    """Async :class:`~core.contracts.Prober` implementation.

    Parameters
    ----------
    store:
        Optional store used by :meth:`sweep_stale` (nothing else needs it).
    transport:
        :class:`ProbeTransport`; defaults to :class:`DefaultProbeTransport`.
    max_concurrency:
        Upper bound on simultaneous probes in :meth:`probe_many` (default 8).
    deny_hosts:
        Extra hostnames that must never be probed.  Loopback, private and
        link-local IP literals, ``localhost`` and the recon VM address are
        always refused.
    tunnel_dns_resolver:
        Optional async callable returning the tunnel-side (DoH-through-VM)
        answer for a host; enables the ``dns-poisoned`` canary.  Disabled by
        default (DECISIONS D9 keeps it as cheap insurance).
    hard_timeout:
        Outer guard per transport call.  A transport that ignores its own
        timeout cannot hang the learning loop.
    clock:
        Callable returning an ISO-8601 UTC timestamp, injectable for tests.
    """

    def __init__(
        self,
        store: Store | None = None,
        transport: ProbeTransport | None = None,
        *,
        max_concurrency: int = MAX_CONCURRENCY,
        deny_hosts: Iterable[str] | None = None,
        tunnel_dns_resolver: Callable[[str], Awaitable[Sequence[str]]] | None = None,
        hard_timeout: float = 10.0,
        clock: Callable[[], str] | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        if hard_timeout <= 0:
            raise ValueError("hard_timeout must be > 0")
        self._store = store
        self._transport = transport or DefaultProbeTransport()
        self._max_concurrency = max_concurrency
        self._deny_hosts = {
            normalize_host(item) for item in (deny_hosts or ()) if item and normalize_host(item)
        }
        self._tunnel_dns_resolver = tunnel_dns_resolver
        self._hard_timeout = hard_timeout
        self._clock = clock or _utc_now_iso

    @property
    def deny_hosts(self) -> tuple[str, ...]:
        """Normalised hosts this prober must never probe (e.g. the target server)."""

        return tuple(sorted(self._deny_hosts))

    # -- public API ----------------------------------------------------

    async def probe(self, host: str) -> ProbeResult:
        """Probe ``host`` directly and through the proxy, and classify it."""

        normalized = normalize_host(host)
        if not normalized or self._is_denied(normalized):
            logger.debug("probe skipped for excluded host %r", host)
            return ProbeResult(
                host=normalized or host,
                direct="unreachable",
                proxy="unreachable",
                rtt_direct_ms=None,
                rtt_proxy_ms=None,
                method="unknown",
                resolved_direct=[],
                resolved_proxy=[],
            )

        direct_outcome, proxy_outcome = await asyncio.gather(
            self._guarded(self._transport.probe_direct(normalized)),
            self._guarded(self._transport.probe_proxy(normalized)),
        )

        resolved_proxy = list(proxy_outcome.resolved_ips)
        if self._tunnel_dns_resolver is not None:
            try:
                tunnel_answer = await asyncio.wait_for(
                    self._tunnel_dns_resolver(normalized), self._hard_timeout
                )
                resolved_proxy = list(tunnel_answer)
            except (asyncio.TimeoutError, OSError):
                logger.debug("tunnel DNS canary failed for %s", normalized)
            except Exception:  # pragma: no cover - resolver is injectable
                logger.exception("tunnel DNS canary error for %s", normalized)

        method = classify(
            direct_outcome.verdict,
            proxy_outcome.verdict,
            direct_outcome.resolved_ips,
            resolved_proxy,
        )
        return ProbeResult(
            host=normalized,
            direct=direct_outcome.verdict,
            proxy=proxy_outcome.verdict,
            rtt_direct_ms=direct_outcome.rtt_ms,
            rtt_proxy_ms=proxy_outcome.rtt_ms,
            method=method,
            resolved_direct=list(direct_outcome.resolved_ips),
            resolved_proxy=resolved_proxy,
        )

    async def probe_many(self, hosts: Sequence[str]) -> list[ProbeResult]:
        """Probe several hosts with a concurrency cap, preserving order."""

        semaphore = asyncio.Semaphore(self._max_concurrency)

        async def one(host: str) -> ProbeResult:
            async with semaphore:
                return await self.probe(host)

        return list(await asyncio.gather(*(one(host) for host in hosts)))

    async def sweep_stale(self, net_key: str, older_than_s: int) -> list[ProbeResult]:
        """Re-probe blocked hosts whose ``last_checked`` is older than the TTL.

        Requires the ``store`` constructor argument.  Whitelisted, excluded and
        non-blocked hosts are skipped; results update ``store.record``.
        """

        if self._store is None:
            return []
        try:
            profiles = self._store.list_networks()
        except Exception:  # pragma: no cover - store is injectable
            logger.exception("sweep_stale could not list networks")
            return []
        profile = next((p for p in profiles if p.network.key == net_key), None)
        if profile is None:
            return []

        now = datetime.now(timezone.utc)
        stale: list[str] = []
        for host, record in profile.domains.items():
            if not record.blocked or host in profile.whitelist:
                continue
            if self._is_denied(host):
                continue
            if not _is_stale(record.last_checked, older_than_s, now):
                continue
            stale.append(host)

        results = await self.probe_many(stale)
        for result in results:
            previous = profile.domains.get(result.host)
            updated = self.merge_record(previous, result)
            try:
                self._store.record(net_key, result.host, updated)
            except KeyError:
                logger.warning("sweep_stale: profile %s vanished", net_key)
                break
        return results

    # -- record maintenance -------------------------------------------

    def merge_record(
        self,
        previous: DomainRecord | None,
        result: ProbeResult,
        *,
        ttl: int | None = None,
    ) -> DomainRecord:
        """Fold a probe result into a :class:`DomainRecord`.

        Counters accumulate; ``blocked`` follows the classification except for
        ``unknown`` (both paths failed), where the previous decision is kept.
        Confidence uses a Laplace-style smoothing prior::

            blocked:      (direct_fail + 1) / (direct_fail + direct_ok + 2)
            not blocked:  (direct_ok + 1)   / (direct_ok + direct_fail + 2)

        so a single observation never reaches 0.0 or 1.0.
        """

        if result.method not in _VALID_METHODS:
            raise ValueError(f"invalid method: {result.method!r}")
        if previous is None:
            record = DomainRecord(blocked=False, confidence=0.5, method="unknown")
        else:
            record = replace(
                previous,
                resolved_direct=list(previous.resolved_direct),
                resolved_proxy=list(previous.resolved_proxy),
            )

        if result.direct == "ok":
            record.direct_ok += 1
        else:
            record.direct_fail += 1
        if result.proxy == "ok":
            record.proxy_ok += 1
        else:
            record.proxy_fail += 1

        record.method = result.method
        if result.method == "unknown":
            blocked = previous.blocked if previous is not None else False
        else:
            blocked = result.method != "clean"
        record.blocked = blocked

        total = record.direct_ok + record.direct_fail
        if blocked:
            record.confidence = (record.direct_fail + 1) / (total + 2)
        else:
            record.confidence = (record.direct_ok + 1) / (total + 2)
        record.confidence = min(1.0, max(0.0, record.confidence))

        if result.resolved_direct:
            record.resolved_direct = list(result.resolved_direct)
        if result.resolved_proxy:
            record.resolved_proxy = list(result.resolved_proxy)
        record.last_checked = self._clock()
        if ttl is not None:
            record.ttl = int(ttl)
        return record

    # -- internals -----------------------------------------------------

    async def _guarded(self, coro: Awaitable[ProbeOutcome]) -> ProbeOutcome:
        try:
            outcome = await asyncio.wait_for(coro, self._hard_timeout)
        except asyncio.TimeoutError:
            return ProbeOutcome("timeout")
        except Exception:  # pragma: no cover - transport is injectable
            logger.exception("probe transport failed")
            return ProbeOutcome("unreachable")
        if outcome.verdict not in VALID_VERDICTS:
            logger.warning("transport returned unknown verdict %r", outcome.verdict)
            return ProbeOutcome("unreachable", outcome.rtt_ms, outcome.resolved_ips)
        return outcome

    def _is_denied(self, host: str) -> bool:
        if host in self._deny_hosts:
            return True
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return (
            address.is_loopback
            or address.is_private
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_stale(last_checked: str, older_than_s: int, now: datetime) -> bool:
    if not last_checked:
        return True
    try:
        stamp = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
    except ValueError:
        return True
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return now - stamp >= timedelta(seconds=older_than_s)
