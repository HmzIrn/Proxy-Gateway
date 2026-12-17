"""Classify *how* this network blocks a set of hosts.

Recon tool for the Proxy Gateway. For every host it gathers four independent
observations and turns them into one verdict:

    system DNS   socket.getaddrinfo (the resolver every app on this box uses)
    DoH          https://dns.google/resolve (an out-of-band second opinion)
    direct       TCP connect -> TLS handshake (SNI=host) -> HTTP GET -> read >= 1 byte
    proxy        optional SOCKS5 CONNECT -> same TLS+HTTP, only with --proxy

Why the direct probe must read a byte: on Campus-WiFi the gateway completes TCP
and then stalls after the ClientHello, so "handshake ok" alone proves nothing
(see DECISIONS.md D13).

Usage::

    python -m tools.diagnose
    python -m tools.diagnose --hosts steamcommunity.com,store.epicgames.com
    python -m tools.diagnose --json
    python -m tools.diagnose --proxy socks5h://127.0.0.1:1081 --timeout 2.5

Exit code is 0 for a completed run (whatever the verdicts), 2 for usage errors.

Verdict vocabulary (this tool, richer than contracts.Method because it also
covers the DNS layer):

    CLEAN         direct probe completed a TLS handshake and read >= 1 byte
    SNI_BLOCKED   TCP connected but TLS handshake / first read hung (or reset,
                  or TLS error) while DNS resolves normally; proxy ok when tested
    IP_BLOCKED    TCP connect itself failed/timed out for every resolved IP
    DNS_POISONED  strong evidence only: system NXDOMAIN while DoH returns A, or
                  every system answer is a sinkhole/private address. Plain
                  disjoint public sets (CDN edge divergence) are reported as
                  "dns_state: differ" and do NOT force this verdict
    DNS_FAILED    system DNS failed *and* DoH returned no A records
    UNKNOWN       anything else (notably: direct and proxy both fail)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import locale
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterable, Sequence

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

# Probe verdicts (per transport attempt).
OK = "ok"
TIMEOUT = "timeout"
RESET = "reset"
TLS_ERROR = "tls_error"
DNS_BAD = "dns_bad"
CONNECT_FAILED = "connect_failed"
NOT_TESTED = "not-tested"

# Phases, used to tell "connect hung" from "handshake hung" from "read hung".
PHASE_DNS = "dns"
PHASE_CONNECT = "connect"
PHASE_PROXY = "proxy"
PHASE_HANDSHAKE = "handshake"
PHASE_READ = "read"
PHASE_DONE = "done"

# Host verdicts.
CLEAN = "CLEAN"
SNI_BLOCKED = "SNI_BLOCKED"
IP_BLOCKED = "IP_BLOCKED"
DNS_POISONED = "DNS_POISONED"
DNS_FAILED = "DNS_FAILED"
UNKNOWN = "UNKNOWN"

VERDICT_ORDER = (CLEAN, SNI_BLOCKED, IP_BLOCKED, DNS_POISONED, DNS_FAILED, UNKNOWN)

CONTROL_HOSTS = ("example.com", "github.com", "cloudflare.com")
BLOCKED_HOSTS = (
    "steamcommunity.com",
    "store.steampowered.com",
    "api.steampowered.com",
    "store.epicgames.com",
    "launcher.epicgames.com",
)
DEFAULT_HOSTS = CONTROL_HOSTS + BLOCKED_HOSTS

DEFAULT_TIMEOUT = 2.5
HTTPS_PORT = 443
USER_AGENT = "Mozilla/5.0"
HTTP_REQUEST = (
    "GET / HTTP/1.1\r\n"
    "Host: {host}\r\n"
    "Connection: close\r\n"
    "User-Agent: " + USER_AGENT + "\r\n"
    "\r\n"
).encode("ascii")


# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DnsAnswer:
    """Result of one name-resolution attempt."""

    ips: tuple[str, ...] = ()
    error: str | None = None
    source: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.ips)

    @property
    def empty(self) -> bool:
        return not self.ips


@dataclass(frozen=True)
class ProbeReport:
    """One transport attempt against one host."""

    verdict: str
    ms: int | None = None
    detail: str = ""
    phase: str = PHASE_DONE
    ip: str | None = None
    status_line: str | None = None
    cert_issuer: str | None = None

    @property
    def ok(self) -> bool:
        return self.verdict == OK


@dataclass(frozen=True)
class HostReport:
    """Everything known about one host, plus the verdict."""

    host: str
    system: DnsAnswer
    doh: DnsAnswer
    direct: ProbeReport
    proxy: ProbeReport | None
    verdict: str
    detail: str

    @property
    def dns_state(self) -> str:
        """'match' | 'differ' | 'poisoned' | 'unverified' | 'failed'."""
        return _dns_state(self.system, self.doh)


@dataclass(frozen=True)
class Transport:
    """Injectable probe layer. Tests pass fakes; the CLI passes ``live_transport()``."""

    resolve_system: Callable[[str], DnsAnswer]
    resolve_doh: Callable[[str], DnsAnswer]
    probe_direct: Callable[[str, tuple[str, ...]], ProbeReport]
    probe_proxy: Callable[[str, str, tuple[str, ...]], ProbeReport]


# --------------------------------------------------------------------------- #
# Pure classification (no I/O — this is what the unit tests exercise)
# --------------------------------------------------------------------------- #


def _ms_since(t0: float) -> int:
    return int(round((time.perf_counter() - t0) * 1000))


def _fmt_ips(ips: Sequence[str], limit: int = 3) -> str:
    if not ips:
        return "[]"
    shown = ", ".join(ips[:limit])
    extra = len(ips) - limit
    return f"[{shown}{f', +{extra}' if extra > 0 else ''}]"


def _is_sinkhole(ip: str) -> bool:
    """True for addresses no public host should ever be resolved to."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    )


def _dns_state(system: DnsAnswer, doh: DnsAnswer) -> str:
    """Compare the two resolvers without crying wolf on CDN geo-DNS.

    'failed'      neither resolver produced an address
    'unverified'  DoH gave no answer, so there is nothing to compare against
    'poisoned'    system failed (NXDOMAIN) while DoH returned A, or every
                  system answer is a sinkhole/private/loopback address
    'differ'      both answered public addresses, disjoint sets — report it,
                  but this is normal CDN edge divergence, not proof of poisoning
    'match'       the address sets overlap
    """
    if not system.ips and not doh.ips:
        return "failed"
    if not doh.ips:
        return "unverified"
    if not system.ips:
        return "poisoned"
    if all(_is_sinkhole(ip) for ip in system.ips):
        return "poisoned"
    return "match" if not set(system.ips).isdisjoint(doh.ips) else "differ"


def _dns_poisoned(system: DnsAnswer, doh: DnsAnswer) -> bool:
    return _dns_state(system, doh) == "poisoned"


def _tcp_blocked(report: ProbeReport) -> bool:
    """TCP connect itself never completed."""
    if report.phase != PHASE_CONNECT:
        return False
    return report.verdict in (CONNECT_FAILED, TIMEOUT, RESET, DNS_BAD)


def _post_connect_failure(report: ProbeReport) -> bool:
    """TCP connected but TLS/HTTP did not complete (the SNI-keyed signature)."""
    return report.phase in (PHASE_HANDSHAKE, PHASE_READ) and report.verdict in (
        TIMEOUT,
        TLS_ERROR,
        RESET,
    )


def _dns_note(system: DnsAnswer, doh: DnsAnswer) -> str:
    state = _dns_state(system, doh)
    if state == "match":
        return f"DNS normal ({len(system.ips)} A, system == DoH)"
    if state == "differ":
        return (
            f"DNS differs (CDN edge, not poisoning): system {_fmt_ips(system.ips)} "
            f"vs DoH {_fmt_ips(doh.ips)}"
        )
    if state == "poisoned":
        return (
            f"DNS poisoned: system {_fmt_ips(system.ips)}"
            f"{f' ({system.error})' if system.error and not system.ips else ''} "
            f"vs DoH {_fmt_ips(doh.ips)}"
        )
    if state == "failed":
        return "DNS failed on both resolvers"
    return f"DNS unverified (system {_fmt_ips(system.ips)}, DoH {doh.error or 'no answer'})"


def _proxy_note(proxy: ProbeReport | None) -> str:
    if proxy is None:
        return "proxy not tested"
    if proxy.ok:
        return f"proxy ok in {proxy.ms} ms"
    return f"proxy {proxy.verdict} ({proxy.ms} ms)"


def classify(
    host: str,
    system: DnsAnswer,
    doh: DnsAnswer,
    direct: ProbeReport,
    proxy: ProbeReport | None = None,
) -> HostReport:
    """Turn four observations into one honest verdict. Pure; no network access.

    Order of precedence:
      CLEAN        direct worked — nothing else matters
      DNS_FAILED   no resolver produced an address at all
      DNS_POISONED strong DNS evidence (NXDOMAIN-vs-A, or a sinkhole answer);
                   must beat SNI_BLOCKED, else a poisoned address would look
                   like an SNI-keyed hang
      IP_BLOCKED   DNS fine, TCP connect never completed
      SNI_BLOCKED  DNS fine, TCP fine, TLS/read hung — proxy ok when tested
      UNKNOWN      direct and proxy both fail, or nothing else fits
    """

    def make(verdict: str, detail: str) -> HostReport:
        return HostReport(host, system, doh, direct, proxy, verdict, detail)

    # 1. The only positive proof: handshake completed and a byte came back.
    if direct.ok:
        bits = [f"direct ok in {direct.ms} ms"]
        if direct.status_line:
            bits.append(direct.status_line)
        if direct.cert_issuer:
            bits.append(f"cert {direct.cert_issuer}")
        if proxy is not None:
            bits.append(_proxy_note(proxy))
        return make(CLEAN, "; ".join(bits))

    # 2. Nothing resolved anywhere.
    if not system.ips and not doh.ips:
        return make(
            DNS_FAILED,
            f"system DNS: {system.error or 'no A record'}; "
            f"DoH: {doh.error or 'no A record'}; direct {direct.verdict}",
        )

    # 3. Resolvers disagree in a way that is actually evidence of poisoning.
    if _dns_poisoned(system, doh):
        return make(
            DNS_POISONED,
            f"{_dns_note(system, doh)}; direct {direct.verdict}",
        )

    # 4. TCP itself never came up.
    if _tcp_blocked(direct):
        return make(
            IP_BLOCKED,
            f"TCP connect {direct.verdict} in {direct.ms} ms ({direct.detail}); "
            f"{_dns_note(system, doh)}",
        )

    # 5. TCP came up, TLS/HTTP hung -> SNI-keyed blocking, unless the proxy
    #    also failed (then we have no proof of the SNI mechanism).
    if _post_connect_failure(direct):
        phase_text = (
            "handshake"
            if direct.phase == PHASE_HANDSHAKE
            else "first-byte read"
        )
        if proxy is not None and not proxy.ok:
            return make(
                UNKNOWN,
                f"direct {direct.verdict} at {phase_text} ({direct.ms} ms); "
                f"{_proxy_note(proxy)} - both paths failed, no proof of SNI keying",
            )
        if direct.verdict == RESET:
            kind = "reset during TLS handshake (sni-reset signature)"
        elif direct.verdict == TLS_ERROR:
            kind = f"TLS error ({direct.detail})"
        else:
            kind = f"hang at {phase_text} (silent drop, no reset)"
        return make(
            SNI_BLOCKED,
            f"direct {kind} after {direct.ms} ms; {_dns_note(system, doh)}; "
            f"{_proxy_note(proxy)}",
        )

    # 6. Fallback.
    return make(
        UNKNOWN,
        f"direct {direct.verdict} ({direct.detail or 'no detail'}); "
        f"{_dns_note(system, doh)}; {_proxy_note(proxy)}",
    )


# --------------------------------------------------------------------------- #
# Live transport: system DNS, DoH, direct TLS+HTTP, SOCKS5 proxy
# --------------------------------------------------------------------------- #


def _oserr(exc: BaseException) -> str:
    name = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
    return str(name)


def resolve_system(host: str, timeout: float = DEFAULT_TIMEOUT) -> DnsAnswer:
    """Resolve with the OS resolver — the same path every app on this box uses."""
    try:
        infos = socket.getaddrinfo(
            host, HTTPS_PORT, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        return DnsAnswer(error=f"gaierror {exc.errno}: {exc.strerror}", source="system")
    except OSError as exc:
        return DnsAnswer(error=f"{type(exc).__name__}: {exc}", source="system")
    ips = tuple(dict.fromkeys(info[4][0] for info in infos))
    if not ips:
        return DnsAnswer(error="no A record", source="system")
    return DnsAnswer(ips=ips, source="system")


def resolve_doh(host: str, timeout: float = DEFAULT_TIMEOUT) -> DnsAnswer:
    """Resolve via Google DoH, bypassing any configured system proxy."""
    query = urllib.parse.urlencode({"name": host, "type": "A"})
    url = f"https://dns.google/resolve?{query}"
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "proxy-gateway-diagnose/1"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - best effort by design
        return DnsAnswer(error=f"{type(exc).__name__}: {exc}", source="doh")

    status = payload.get("Status", 0)
    answers = [
        str(record.get("data"))
        for record in payload.get("Answer", []) or []
        if record.get("type") == 1
    ]
    ips = tuple(dict.fromkeys(answers))
    if ips:
        return DnsAnswer(ips=ips, source="doh")
    if status == 3:
        return DnsAnswer(error="NXDOMAIN", source="doh")
    if status:
        return DnsAnswer(error=f"dns status {status}", source="doh")
    return DnsAnswer(error="no A record", source="doh")


def _tls_context() -> ssl.SSLContext:
    # No verification on purpose: we want to observe whether the handshake
    # completes at all, not to validate the certificate.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _cert_issuer(tls_sock: ssl.SSLSocket) -> str | None:
    """Best-effort issuer name from the peer certificate (private API, guarded)."""
    try:
        der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return None
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(pem)
            info = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        issuer = dict(entry[0] for entry in info.get("issuer", ()))
        return issuer.get("organizationName") or issuer.get("commonName")
    except Exception:  # noqa: BLE001 - purely cosmetic
        return None


def _finish_tls_http(
    host: str,
    sock: socket.socket,
    t0: float,
    timeout: float,
    *,
    ip: str | None,
    where: str,
) -> ProbeReport:
    """Handshake with SNI=host, send a GET, require >= 1 byte back."""
    ctx = _tls_context()
    try:
        sock.settimeout(timeout)
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except socket.timeout:
            return ProbeReport(
                TIMEOUT,
                _ms_since(t0),
                f"TLS handshake (SNI={host}) timed out after {timeout:g}s via {where}",
                phase=PHASE_HANDSHAKE,
                ip=ip,
            )
        except ssl.SSLError as exc:
            return ProbeReport(
                TLS_ERROR,
                _ms_since(t0),
                f"TLS handshake failed via {where}: {getattr(exc, 'reason', None) or exc}",
                phase=PHASE_HANDSHAKE,
                ip=ip,
            )
        except OSError as exc:
            return ProbeReport(
                RESET,
                _ms_since(t0),
                f"TLS handshake aborted via {where}: {_oserr(exc)}",
                phase=PHASE_HANDSHAKE,
                ip=ip,
            )

        with tls:
            issuer = _cert_issuer(tls)
            try:
                tls.sendall(HTTP_REQUEST.replace(b"{host}", host.encode("idna")))
            except socket.timeout:
                return ProbeReport(
                    TIMEOUT,
                    _ms_since(t0),
                    f"HTTP request write timed out after {timeout:g}s via {where}",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )
            except OSError as exc:
                return ProbeReport(
                    RESET,
                    _ms_since(t0),
                    f"HTTP request write failed via {where}: {_oserr(exc)}",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )

            try:
                data = tls.recv(4096)
            except socket.timeout:
                return ProbeReport(
                    TIMEOUT,
                    _ms_since(t0),
                    f"handshake ok but first byte read timed out after {timeout:g}s "
                    f"via {where}",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )
            except ssl.SSLError as exc:
                return ProbeReport(
                    TLS_ERROR,
                    _ms_since(t0),
                    f"read failed via {where}: {getattr(exc, 'reason', None) or exc}",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )
            except OSError as exc:
                return ProbeReport(
                    RESET,
                    _ms_since(t0),
                    f"read aborted via {where}: {_oserr(exc)}",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )

            if not data:
                return ProbeReport(
                    RESET,
                    _ms_since(t0),
                    f"connection closed without data via {where} (handshake ok)",
                    phase=PHASE_READ,
                    ip=ip,
                    cert_issuer=issuer,
                )

            status = data.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
            return ProbeReport(
                OK,
                _ms_since(t0),
                f"TLS+HTTP ok via {where}",
                phase=PHASE_DONE,
                ip=ip,
                status_line=status or None,
                cert_issuer=issuer,
            )
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_direct(
    host: str, ips: Sequence[str], timeout: float = DEFAULT_TIMEOUT
) -> ProbeReport:
    """TCP connect (trying the resolved addresses within one timeout budget)."""
    if not ips:
        return ProbeReport(
            DNS_BAD, None, "no address to connect to", phase=PHASE_DNS
        )

    t0 = time.perf_counter()
    deadline = t0 + timeout
    sock: socket.socket | None = None
    tried: list[str] = []
    timed_out = False
    refused = False
    last_error = ""

    for ip in ips:
        remaining = deadline - time.perf_counter()
        if remaining <= 0.05:
            last_error = last_error or f"connect budget {timeout:g}s exhausted"
            break
        tried.append(ip)
        try:
            sock = socket.create_connection((ip, HTTPS_PORT), timeout=remaining)
            break
        except socket.timeout:
            timed_out = True
            last_error = f"TCP connect to {ip}:{HTTPS_PORT} timed out"
        except OSError as exc:
            refused = True
            last_error = f"TCP connect to {ip}:{HTTPS_PORT} failed: {_oserr(exc)}"

    if sock is None:
        verdict = TIMEOUT if timed_out and not refused else CONNECT_FAILED
        return ProbeReport(
            verdict,
            _ms_since(t0),
            f"{last_error} (tried {len(tried)}/{len(ips)} addresses)",
            phase=PHASE_CONNECT,
            ip=tried[-1] if tried else None,
        )

    return _finish_tls_http(
        host, sock, t0, timeout, ip=tried[-1] if tried else None, where=f"direct {tried[-1]}"
    )


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buffer = b""
    while len(buffer) < count:
        chunk = sock.recv(count - len(buffer))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buffer += chunk
    return buffer


_SOCKS_ERRORS = {
    1: "general failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def parse_proxy(url: str) -> tuple[str, int] | None:
    """Parse socks5:// or socks5h://host:port (no auth)."""
    parsed = urllib.parse.urlsplit(url if "://" in url else f"socks5h://{url}")
    if parsed.scheme not in ("socks5", "socks5h"):
        return None
    if not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None  # no-auth only
    return parsed.hostname, parsed.port or 1080


def probe_proxy(
    host: str,
    proxy_url: str,
    ips: Sequence[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> ProbeReport:
    """SOCKS5 CONNECT (hostname address type) then the same TLS+HTTP check."""
    target = parse_proxy(proxy_url)
    if target is None:
        return ProbeReport(
            CONNECT_FAILED,
            None,
            f"unsupported proxy URL {proxy_url!r} (want socks5h://host:port, no auth)",
            phase=PHASE_PROXY,
        )
    proxy_host, proxy_port = target
    where = f"socks5 {proxy_host}:{proxy_port}"

    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except socket.timeout:
        return ProbeReport(
            TIMEOUT,
            _ms_since(t0),
            f"TCP connect to proxy {proxy_host}:{proxy_port} timed out",
            phase=PHASE_PROXY,
        )
    except OSError as exc:
        return ProbeReport(
            CONNECT_FAILED,
            _ms_since(t0),
            f"TCP connect to proxy {proxy_host}:{proxy_port} failed: {_oserr(exc)}",
            phase=PHASE_PROXY,
        )

    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")  # version 5, one method, no auth
        greeting = _recv_exact(sock, 2)
        if greeting[0] != 5 or greeting[1] != 0:
            return ProbeReport(
                CONNECT_FAILED,
                _ms_since(t0),
                f"{where}: greeting rejected (method 0x{greeting[1]:02x})",
                phase=PHASE_PROXY,
            )

        host_bytes = host.encode("idna")
        sock.sendall(
            b"\x05\x01\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + struct.pack(">H", HTTPS_PORT)
        )
        head = _recv_exact(sock, 4)
        if head[1] != 0:
            return ProbeReport(
                CONNECT_FAILED,
                _ms_since(t0),
                f"{where}: CONNECT {host}:{HTTPS_PORT} failed: "
                f"{_SOCKS_ERRORS.get(head[1], f'error {head[1]}')}",
                phase=PHASE_PROXY,
            )
        atyp = head[3]
        if atyp == 1:  # IPv4
            _recv_exact(sock, 4)
        elif atyp == 3:  # domain
            _recv_exact(sock, _recv_exact(sock, 1)[0])
        elif atyp == 4:  # IPv6
            _recv_exact(sock, 16)
        _recv_exact(sock, 2)  # bound port
    except socket.timeout:
        sock.close()
        return ProbeReport(
            TIMEOUT,
            _ms_since(t0),
            f"{where}: SOCKS5 negotiation timed out after {timeout:g}s",
            phase=PHASE_PROXY,
        )
    except (OSError, ConnectionError) as exc:
        sock.close()
        return ProbeReport(
            RESET,
            _ms_since(t0),
            f"{where}: SOCKS5 negotiation aborted: {_oserr(exc)}",
            phase=PHASE_PROXY,
        )

    return _finish_tls_http(host, sock, t0, timeout, ip=proxy_host, where=where)


def live_transport(timeout: float = DEFAULT_TIMEOUT) -> Transport:
    """The real thing, bound to one timeout value."""

    return Transport(
        resolve_system=lambda host: resolve_system(host, timeout),
        resolve_doh=lambda host: resolve_doh(host, timeout),
        probe_direct=lambda host, ips: probe_direct(host, ips, timeout),
        probe_proxy=lambda host, proxy, ips: probe_proxy(host, proxy, ips, timeout),
    )


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def run(
    hosts: Sequence[str],
    transport: Transport,
    *,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int | None = None,
) -> list[HostReport]:
    """Probe every host concurrently, then classify. Preserves input order."""
    if not hosts:
        return []

    def one(host: str) -> HostReport:
        system = transport.resolve_system(host)
        doh = transport.resolve_doh(host)
        ips = system.ips or doh.ips
        direct = transport.probe_direct(host, ips)
        prox = transport.probe_proxy(host, proxy, ips) if proxy else None
        return classify(host, system, doh, direct, prox)

    workers = max_workers or min(16, max(4, len(hosts)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, hosts))


# --------------------------------------------------------------------------- #
# Local network facts (best effort, never fatal)
# --------------------------------------------------------------------------- #


def _run(cmd: Sequence[str], timeout: float = 8.0) -> str:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    raw = proc.stdout or b""
    encodings = ["oem", "utf-8", locale.getpreferredencoding(False) or "cp1252"]
    for encoding in encodings:
        try:
            return raw.decode(encoding, errors="replace")
        except LookupError:
            continue
    return raw.decode("utf-8", errors="replace")


def _local_ipv4() -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def _parse_dns_servers(text: str) -> list[str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.search(r"DNS Servers[^:\n]*:\s*(.*)$", line)
        if not match:
            continue
        servers = re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", match.group(1))
        for follow in lines[index + 1 :]:
            candidate = follow.strip()
            if not candidate:
                break
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", candidate):
                servers.append(candidate)
                continue
            break
        if servers:
            return list(dict.fromkeys(servers))
    return []


def _arp_mac(ip: str | None) -> str | None:
    if not ip:
        return None
    for line in _run(["arp", "-a"]).splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != ip:
            continue
        mac = parts[1].replace("-", ":").lower()
        if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            return mac
    return None


def collect_network_facts() -> dict:
    """SSID/BSSID/IPv4/subnet/gateway/gateway MAC/DNS. Missing fields stay None."""
    facts: dict = {
        "ssid": None,
        "bssid": None,
        "ipv4": None,
        "subnet": None,
        "gateway": None,
        "gateway_mac": None,
        "dns": [],
        "notes": [],
    }

    wlan = _run(["netsh", "wlan", "show", "interfaces"])
    if wlan:
        ssid = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", wlan, re.M)
        bssid = re.search(r"^\s*(?:AP\s+)?BSSID\s*:\s*(.+?)\s*$", wlan, re.M)
        state = re.search(r"^\s*State\s*:\s*(.+?)\s*$", wlan, re.M)
        if ssid:
            facts["ssid"] = ssid.group(1)
        if bssid:
            facts["bssid"] = bssid.group(1).lower()
        if state and state.group(1).strip().lower() != "connected":
            facts["notes"].append(f"wlan state: {state.group(1).strip()}")
    else:
        facts["notes"].append("netsh wlan unavailable")

    ipconfig = _run(["ipconfig", "/all"])
    if ipconfig:
        ipv4 = re.search(r"IPv4[^:\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", ipconfig)
        mask = re.search(r"Subnet Mask[^:\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", ipconfig)
        gateway = re.search(r"Default Gateway[^:\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", ipconfig)
        if ipv4:
            facts["ipv4"] = ipv4.group(1)
        if mask and facts["ipv4"]:
            try:
                network = ipaddress.IPv4Network(
                    f"{facts['ipv4']}/{mask.group(1)}", strict=False
                )
                facts["subnet"] = str(network)
            except ValueError:
                facts["notes"].append("subnet mask unparsable")
        if gateway:
            facts["gateway"] = gateway.group(1)
        facts["dns"] = _parse_dns_servers(ipconfig)
        if not facts["ipv4"]:
            facts["notes"].append("ipconfig IPv4 label not recognised")
    else:
        facts["notes"].append("ipconfig unavailable")

    if not facts["ipv4"]:
        facts["ipv4"] = _local_ipv4()

    facts["gateway_mac"] = _arp_mac(facts["gateway"])

    return facts


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #


def _cell(value: object) -> str:
    if value is None or value == "":
        return "n/a"
    return str(value).replace("|", "\\|").replace("\n", " ")


def _dns_cell(answer: DnsAnswer) -> str:
    if answer.ips:
        return _cell(_fmt_ips(answer.ips, limit=2))
    return _cell(answer.error or "no answer")


def _probe_cell(report: ProbeReport | None, *, tested: bool) -> str:
    if report is None:
        return NOT_TESTED if not tested else "n/a"
    if report.ms is None:
        return f"{report.verdict}"
    suffix = ""
    if report.verdict == TIMEOUT and report.phase in (PHASE_HANDSHAKE, PHASE_READ):
        suffix = f" ({report.phase})"
    return f"{report.verdict} {report.ms} ms{suffix}"


def render_markdown(
    reports: Sequence[HostReport],
    *,
    network: dict | None = None,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    generated: str | None = None,
) -> str:
    generated = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    lines: list[str] = ["# Network blocking diagnosis", ""]
    lines.append(
        f"Generated {generated}; per-phase direct timeout {timeout:g} s; "
        f"proxy {proxy or 'not used'}"
    )
    lines.append("")

    if network is not None:
        lines.append("## Local network")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("|---|---|")
        for key, label in (
            ("ssid", "SSID"),
            ("bssid", "BSSID"),
            ("ipv4", "IPv4"),
            ("subnet", "Subnet"),
            ("gateway", "Gateway"),
            ("gateway_mac", "Gateway MAC"),
        ):
            lines.append(f"| {label} | {_cell(network.get(key))} |")
        dns = network.get("dns") or []
        lines.append(f"| DNS | {_cell(', '.join(dns) if dns else None)} |")
        notes = network.get("notes") or []
        if notes:
            lines.append(f"| Notes | {_cell('; '.join(notes))} |")
        lines.append("")

    lines.append("## Probes")
    lines.append("")
    lines.append("| Host | System DNS | DoH | Direct | Proxy | Verdict | Detail |")
    lines.append("|---|---|---|---|---|---|---|")
    for report in reports:
        lines.append(
            "| "
            + " | ".join(
                (
                    _cell(report.host),
                    _dns_cell(report.system),
                    _dns_cell(report.doh),
                    _cell(_probe_cell(report.direct, tested=True)),
                    _cell(_probe_cell(report.proxy, tested=proxy is not None)),
                    _cell(report.verdict),
                    _cell(report.detail),
                )
            )
            + " |"
        )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    counts = {verdict: 0 for verdict in VERDICT_ORDER}
    for report in reports:
        counts[report.verdict] = counts.get(report.verdict, 0) + 1
    lines.append(
        "; ".join(f"**{verdict}** {count}" for verdict, count in counts.items() if count)
        or "no hosts probed"
    )
    lines.append("")

    dns_states = {report.dns_state for report in reports}
    if dns_states == {"match"}:
        lines.append("DNS: clean - system answers match DoH on every host.")
    elif "poisoned" in dns_states:
        poisoned = [r.host for r in reports if r.dns_state == "poisoned"]
        lines.append(f"DNS: POISONED on {', '.join(poisoned)}.")
    elif "failed" in dns_states:
        lines.append("DNS: both resolvers failed on at least one host.")
    elif "differ" in dns_states:
        differ = [r.host for r in reports if r.dns_state == "differ"]
        lines.append(
            "DNS: not poisoned; CDN edge differs from DoH on "
            f"{', '.join(differ)} (both answer public addresses)."
        )
    else:
        lines.append("DNS: unverified (DoH unavailable).")
    lines.append("")
    return "\n".join(lines)


def to_payload(
    reports: Sequence[HostReport],
    *,
    network: dict | None = None,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    generated: str | None = None,
) -> dict:
    generated = generated or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    counts: dict[str, int] = {}
    for report in reports:
        counts[report.verdict] = counts.get(report.verdict, 0) + 1
    return {
        "generated": generated,
        "timeout_s": timeout,
        "proxy": proxy,
        "network": network,
        "hosts": [
            {
                "host": report.host,
                "verdict": report.verdict,
                "detail": report.detail,
                "dns_state": report.dns_state,
                "system_dns": {
                    "ips": list(report.system.ips),
                    "error": report.system.error,
                },
                "doh": {
                    "ips": list(report.doh.ips),
                    "error": report.doh.error,
                },
                "direct": {
                    "verdict": report.direct.verdict,
                    "phase": report.direct.phase,
                    "ms": report.direct.ms,
                    "ip": report.direct.ip,
                    "status_line": report.direct.status_line,
                    "cert_issuer": report.direct.cert_issuer,
                    "detail": report.direct.detail,
                },
                "proxy": None
                if report.proxy is None
                else {
                    "verdict": report.proxy.verdict,
                    "phase": report.proxy.phase,
                    "ms": report.proxy.ms,
                    "status_line": report.proxy.status_line,
                    "cert_issuer": report.proxy.cert_issuer,
                    "detail": report.proxy.detail,
                },
            }
            for report in reports
        ],
        "summary": counts,
    }


def render_json(
    reports: Sequence[HostReport],
    *,
    network: dict | None = None,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    generated: str | None = None,
) -> str:
    return json.dumps(
        to_payload(
            reports,
            network=network,
            proxy=proxy,
            timeout=timeout,
            generated=generated,
        ),
        indent=2,
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def parse_hosts(values: Iterable[str] | None) -> list[str]:
    hosts: list[str] = []
    for value in values or ():
        for part in value.split(","):
            host = part.strip().lower()
            if host and host not in hosts:
                hosts.append(host)
    return hosts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tools.diagnose",
        description="Classify how this network blocks a set of hosts "
        "(SNI drop vs IP block vs DNS poisoning).",
    )
    parser.add_argument(
        "--hosts",
        action="append",
        metavar="H1,H2",
        help="comma-separated hosts; repeatable. Defaults to the recon seed list.",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--proxy",
        metavar="socks5h://HOST:PORT",
        help="optional SOCKS5 proxy for the second probe column (no auth)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"per-phase probe timeout (default {DEFAULT_TIMEOUT})",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: Transport | None = None,
    facts: dict | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.proxy and parse_proxy(args.proxy) is None:
        parser.error(
            f"--proxy {args.proxy!r} unsupported (want socks5h://host:port, no auth)"
        )

    hosts = parse_hosts(args.hosts) or list(DEFAULT_HOSTS)
    network = facts if facts is not None else collect_network_facts()
    reports = run(
        hosts,
        transport or live_transport(args.timeout),
        proxy=args.proxy,
        timeout=args.timeout,
    )

    if args.json:
        output = render_json(
            reports, network=network, proxy=args.proxy, timeout=args.timeout
        )
    else:
        output = render_markdown(
            reports, network=network, proxy=args.proxy, timeout=args.timeout
        )

    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except (AttributeError, ValueError):
        pass
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
