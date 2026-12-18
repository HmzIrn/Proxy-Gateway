"""Learning loop: turn "a connection got no data" into a learned per-network rule.

Implements requirement R5 (DECISIONS D6).  Every :meth:`Observer.tick` polls the
engine's connection table (``controller.connections()``), tracks every live
connection by id, and watches for connections that *disappear* after receiving
only a TLS-handshake-sized amount of data.  Those are suspects: the host is
probed once directly and once through the local proxy; when the direct path
fails and the proxy path works the host is recorded as blocked in the current
network's profile, the sing-box rule set is rewritten and the controller
hot-reloads.

Suspect timing (DECISIONS D6, corrected against live Campus-WiFi):

* a connection that **hung** (lifetime greater than ``suspect_grace_s``,
  default 2 s) is a suspect when it downloaded at most
  ``suspect_max_download`` bytes (default 32 KiB);
* a connection that **died fast** (lifetime shorter than ``short_fail_s``,
  default 1 s) is a suspect only when it downloaded zero bytes;
* a connection whose ``started`` timestamp was unparseable and that was seen
  on a single tick and vanished on the very next one (the only lifetime
  information we have is one poll interval) follows the hung rule.

The byte threshold matters: on Campus-WiFi the router lets the TLS handshake
complete (certificates are downloaded, ~5-6 KiB in ``/connections``) but drops
the first application-data read, so the connection hangs with a non-zero
download.  A strict "download == 0" rule would never learn these hosts.  The
threshold is only applied to hung connections, so normal short transfers that
delivered payload are not probed.  A direct probe still distinguishes the case
(the probe sends a minimal GET and requires an application byte back).

Live stall (added after live Campus-WiFi evidence): when a client gives up on a
hung connection, sing-box keeps the flow listed in ``/connections`` until its
own read timeout expires (minutes), so waiting for the connection to disappear
is not enough.  A listed connection is therefore also a suspect while it is
younger than ``stall_window_s`` (60 s), has not downloaded a single new byte for
more than ``suspect_grace_s`` (2 s) and its total download is at most
``suspect_max_download``.

Other rules:

* Connections whose ``chains`` include the proxy outbound (``"vm"``) are never
  treated as direct-path evidence.
* Hosts are normalised (lower-case, stripped, trailing dot removed).  Empty
  hosts, whitelisted hosts, deny-listed hosts, the VM public address, loopback
  names and private/link-local/reserved/multicast/unspecified IP literals are
  never probed or learned.  Single-label names are ignored because the rule-set
  format cannot express them.
* Probing is debounced per host for ``debounce_s`` (default 60 s) from the last
  probe *attempt*.
* ``reset()`` clears tracked connections and the debounce table (call it from
  ``Engine`` on network change or controller stop/start); the candidate list is
  kept.  An empty snapshot is not itself treated as a reset: a lone blocked
  connection (the only active flow) must still be learned when it disappears.
* Every eligible host seen on any connection (any chain) is kept in an LRU
  candidate list capped at ``max_candidates`` for post-change sweeps.
* ``tick()`` never raises for controller/prober/store/ruleset failures: it logs
  and returns the hosts learned so far.  ``CancelledError`` still propagates.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Iterable

from core.contracts import (
    ConnSnapshot,
    DomainRecord,
    ProbeResult,
    Prober,
    RuleSetWriter,
    SingBoxController,
    Store,
)
from core.prober import VM_PUBLIC_IP, normalize_host

logger = logging.getLogger(__name__)

#: sing-box outbound tag used for the proxy path (DECISIONS section 4).
PROXY_OUTBOUND = "vm"

_VALID_METHODS = {"clean", "ip-blackhole", "dns-poisoned", "sni-reset", "sni-drop", "unknown"}
_LOCAL_NAMES = {"localhost", "localhost.localdomain"}


@dataclass
class _Tracked:
    """Per-connection state kept between ticks."""

    first_seen: datetime
    snapshot: ConnSnapshot
    started: datetime | None
    last_download: int
    last_upload: int
    ticks_seen: int
    last_growth: datetime | None = None

    def __post_init__(self) -> None:
        if self.last_growth is None:
            self.last_growth = self.first_seen


def _parse_iso(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime, or ``None``."""

    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_proxied(chains: Iterable[str] | None) -> bool:
    for chain in chains or ():
        if str(chain).strip().lower() == PROXY_OUTBOUND:
            return True
    return False


def _merge_record(
    previous: DomainRecord | None,
    result: ProbeResult,
    *,
    last_checked: str,
) -> DomainRecord:
    """Local mirror of :meth:`core.prober.Prober.merge_record`.

    Used only when the injected prober does not expose ``merge_record`` (for
    example protocol fakes).  The real :class:`core.prober.Prober` path always
    calls the prober's own method.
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
    record.last_checked = last_checked
    return record


class Observer:
    """Poll the connection table, detect failed direct flows and learn them.

    Parameters
    ----------
    store, prober, ruleset, controller:
        Implementations of the frozen protocols in :mod:`core.contracts`.
    current_key:
        Callable returning the current network key (``None`` when no network is
        active).  Called on every tick that has suspects and re-checked right
        before writing, so learning can never leak into another network's
        profile (R3).
    clock:
        Callable returning the current UTC :class:`datetime`; injectable for
        tests.  Naive datetimes are treated as UTC.
    interval:
        Seconds between ticks in :meth:`run`.
    suspect_grace_s:
        A zero-byte connection that lived longer than this is a suspect.
    short_fail_s:
        A zero-byte connection that lived less than this is a suspect.
    debounce_s:
        Minimum seconds between probe attempts for the same host.
    max_candidates:
        Cap of the LRU candidate list of seen hosts.
    deny_hosts:
        Extra hostnames that must never be probed or learned.  Loopback,
        private/special IP literals, ``localhost`` and the VM public address
        are always refused.
    fail_threshold_s:
        Deprecated compatibility alias for ``suspect_max_download`` (when set,
        it overrides the byte threshold).
    suspect_max_download:
        A connection counts as "got no useful data" when its last observed
        download is ``<= suspect_max_download`` bytes (default 32 KiB, enough
        for a completed TLS handshake/certificate chain).  A direct probe is
        still required before anything is learned.
    stall_window_s:
        A still-listed connection is only considered as a stalled suspect while
        it is younger than this (default 60 s since start/first seen).  Clash
        keeps a dead flow listed for minutes until its own read timeout, while
        older idle keep-alive connections are ignored.
    """

    def __init__(
        self,
        store: Store,
        prober: Prober,
        ruleset: RuleSetWriter,
        controller: SingBoxController,
        *,
        current_key: Callable[[], str | None],
        clock: Callable[[], datetime] | None = None,
        interval: float = 1.0,
        suspect_grace_s: float = 2.0,
        short_fail_s: float = 1.0,
        debounce_s: float = 60.0,
        max_candidates: int = 5000,
        deny_hosts: Iterable[str] | None = None,
        suspect_max_download: int = 32 * 1024,
        fail_threshold_s: int | None = None,
        stall_window_s: float = 60.0,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be > 0")
        if suspect_grace_s < 0 or short_fail_s < 0 or debounce_s < 0:
            raise ValueError("timing thresholds must be >= 0")
        if suspect_max_download < 0:
            raise ValueError("suspect_max_download must be >= 0")
        if stall_window_s <= 0:
            raise ValueError("stall_window_s must be > 0")
        if max_candidates < 1:
            raise ValueError("max_candidates must be >= 1")
        if fail_threshold_s is not None:
            if fail_threshold_s < 0:
                raise ValueError("fail_threshold_s must be >= 0")
            suspect_max_download = int(fail_threshold_s)

        self.store = store
        self.prober = prober
        self.ruleset = ruleset
        self.controller = controller

        self._current_key = current_key
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.interval = float(interval)
        self.suspect_grace_s = float(suspect_grace_s)
        self.short_fail_s = float(short_fail_s)
        self.debounce_s = float(debounce_s)
        self.max_candidates = int(max_candidates)
        self.suspect_max_download = int(suspect_max_download)
        self.stall_window_s = float(stall_window_s)

        self._deny_hosts = {
            normalize_host(item) for item in (deny_hosts or ()) if isinstance(item, str)
        }
        self._deny_hosts.add(normalize_host(VM_PUBLIC_IP))

        self._tracked: dict[str, _Tracked] = {}
        self._last_probe: dict[str, datetime] = {}
        self._candidates: OrderedDict[str, None] = OrderedDict()

    # -- public API ----------------------------------------------------

    def candidates(self) -> list[str]:
        """Seen eligible hosts, oldest first / most recently seen last."""

        return list(self._candidates)

    def reset(self) -> None:
        """Clear tracked connections and debounce state (network change)."""

        self._tracked.clear()
        self._last_probe.clear()

    async def tick(self) -> list[str]:
        """Run one observation cycle and return the hosts learned this tick.

        Never raises for controller/prober/store/ruleset errors; they are
        logged and the cycle carries on.  ``CancelledError`` propagates.
        """

        now = self._now()
        try:
            raw = self.controller.connections()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("observer: controller.connections() failed; skipping tick")
            return []
        snapshots = list(raw or [])

        current: dict[str, ConnSnapshot] = {}
        for snap in snapshots:
            if snap is None or not getattr(snap, "id", None):
                continue
            current[str(snap.id)] = snap

        # Candidate LRU: every eligible host seen on any connection, any chain.
        for snap in current.values():
            host = normalize_host(snap.host or "")
            if host and self._eligible(host):
                self._remember_candidate(host)

        # Pop disappeared connections before awaiting anything so the tracking
        # state stays consistent if a probe takes a while.
        disappeared: list[_Tracked] = []
        for conn_id in [cid for cid in self._tracked if cid not in current]:
            disappeared.append(self._tracked.pop(conn_id))

        for conn_id, snap in current.items():
            download = int(snap.download or 0)
            existing = self._tracked.get(conn_id)
            if existing is None:
                self._tracked[conn_id] = _Tracked(
                    first_seen=now,
                    snapshot=snap,
                    started=_parse_iso(snap.started),
                    last_download=download,
                    last_upload=int(snap.upload or 0),
                    ticks_seen=1,
                    last_growth=now,
                )
            else:
                existing.snapshot = snap
                if download > existing.last_download:
                    existing.last_growth = now
                existing.last_download = download
                existing.last_upload = int(snap.upload or 0)
                existing.started = _parse_iso(snap.started) or existing.started
                existing.ticks_seen += 1

        # Clash keeps a stalled flow listed until its own read timeout expires
        # (minutes), even after the client gave up.  Treat a live connection
        # that has not downloaded a single byte since ``suspect_grace_s`` and
        # stayed below ``suspect_max_download`` as a suspect too.
        stalled = [
            tracked
            for tracked in self._tracked.values()
            if tracked.last_growth is not None
            and (now - tracked.last_growth).total_seconds() > self.suspect_grace_s
            and self._duration(tracked, now) <= self.stall_window_s
            and tracked.last_download <= self.suspect_max_download
        ]
        suspects = disappeared + stalled
        if not suspects:
            return []
        return await self._handle_suspects(suspects, now)

    async def run(self) -> None:
        """Tick forever, sleeping ``interval`` seconds between cycles.

        A failing tick is logged and the loop continues; cancellation
        propagates to the caller.
        """

        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("observer: unhandled error in tick")
            await asyncio.sleep(self.interval)

    async def sweep(self, older_than_s: int) -> list[str]:
        """Re-probe stale blocked hosts and rewrite rules if the set changed.

        Thin wrapper around ``prober.sweep_stale``.  Returns the sorted hosts
        whose blocked status changed (added or removed).  No-op when there is
        no current network, no profile, or nothing changed.
        """

        key = self._current_key()
        if key is None:
            return []
        try:
            before = set(self.store.blocked_hosts(key))
        except KeyError:
            logger.debug("observer: sweep skipped; unknown profile %s", key)
            return []
        except Exception:
            logger.exception("observer: sweep could not read blocked hosts for %s", key)
            return []

        try:
            await self.prober.sweep_stale(key, older_than_s)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("observer: sweep_stale failed for %s", key)
            return []

        try:
            after = set(self.store.blocked_hosts(key))
        except Exception:
            logger.exception("observer: sweep could not re-read blocked hosts for %s", key)
            return []

        changed = sorted(before ^ after)
        if changed:
            if self._current_key() != key:
                logger.debug("observer: network changed during sweep; discarding rewrite")
                return changed
            try:
                self.ruleset.write(key, after)
                self.controller.reload()
            except Exception:
                logger.exception("observer: ruleset/reload failed after sweep for %s", key)
        return changed

    # -- suspect handling ---------------------------------------------

    async def _handle_suspects(self, suspects: list[_Tracked], now: datetime) -> list[str]:
        learned: list[str] = []
        key = self._current_key()
        if key is None:
            logger.debug(
                "observer: no current network key; skipping %d suspect connection(s)",
                len(suspects),
            )
            return []
        profile = self._find_profile(key)
        if profile is None:
            logger.debug("observer: no profile for network %s; skipping suspects", key)
            return []
        whitelist = {
            normalize_host(item) for item in profile.whitelist if isinstance(item, str)
        }

        for tracked in suspects:
            snap = tracked.snapshot
            if _is_proxied(snap.chains):
                logger.debug(
                    "observer: ignoring proxied connection id=%s host=%s", snap.id, snap.host
                )
                continue
            host = normalize_host(snap.host or "")
            if not self._eligible(host):
                logger.debug(
                    "observer: ignoring excluded connection id=%s host=%r", snap.id, snap.host
                )
                continue
            if host in whitelist:
                logger.debug("observer: ignoring whitelisted host %s", host)
                continue

            duration = self._duration(tracked, now)
            if not self._is_suspect(
                tracked.last_download,
                duration,
                started_known=tracked.started is not None,
                ticks_seen=tracked.ticks_seen,
            ):
                logger.debug(
                    "observer: not suspect id=%s host=%s download=%d duration=%.2fs",
                    snap.id,
                    host,
                    tracked.last_download,
                    duration,
                )
                continue

            last_attempt = self._last_probe.get(host)
            if last_attempt is not None and (now - last_attempt).total_seconds() < self.debounce_s:
                logger.debug(
                    "observer: debounced probe for %s (%.1fs since last attempt)",
                    host,
                    (now - last_attempt).total_seconds(),
                )
                continue

            # Record the attempt before awaiting so failures are debounced too.
            self._last_probe[host] = now
            try:
                result = await self.prober.probe(host)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("observer: probe failed for %s", host)
                continue
            if result is None:
                continue

            if result.direct == "ok" or result.proxy != "ok":
                logger.debug(
                    "observer: not blocked host=%s direct=%s proxy=%s method=%s",
                    host,
                    result.direct,
                    result.proxy,
                    result.method,
                )
                continue

            key_now = self._current_key()
            if key_now is None or key_now != key:
                logger.debug(
                    "observer: network changed during probe of %s; discarding result", host
                )
                continue
            fresh = self._find_profile(key_now)
            if fresh is None:
                logger.debug("observer: profile %s vanished; not learning %s", key_now, host)
                continue

            previous = fresh.domains.get(host)
            try:
                record = self._merge(previous, result)
            except Exception:
                logger.exception("observer: could not merge record for %s", host)
                continue

            # A learn decision means direct failed and proxy worked: make sure
            # the record is persisted as blocked with a sane confidence.
            record.blocked = True
            if not (isinstance(record.confidence, (int, float)) and record.confidence > 0.0):
                record.confidence = 0.5

            try:
                self.store.record(key_now, host, record)
            except KeyError:
                logger.warning("observer: profile %s vanished; not learning %s", key_now, host)
                continue
            except Exception:
                logger.exception("observer: store.record failed for %s", host)
                continue

            learned.append(host)
            try:
                blocked = self.store.blocked_hosts(key_now)
                self.ruleset.write(key_now, blocked)
                self.controller.reload()
                # Our own restart drops every tracked flow; do not re-probe
                # them as "disappeared" on the next tick.
                self._tracked.clear()
            except Exception:
                logger.exception("observer: ruleset write/reload failed for %s", host)

            logger.info(
                "observer: learned host=%s method=%s chains_before=%s chains_after=%s",
                host,
                record.method,
                list(snap.chains),
                [PROXY_OUTBOUND],
            )

        return learned

    # -- internals -----------------------------------------------------

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def _iso_now(self) -> str:
        return (
            self._now()
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )

    def _merge(self, previous: DomainRecord | None, result: ProbeResult) -> DomainRecord:
        merge = getattr(self.prober, "merge_record", None)
        if callable(merge):
            return merge(previous, result)
        return _merge_record(previous, result, last_checked=self._iso_now())

    def _eligible(self, host: str) -> bool:
        """True when ``host`` (already normalised) may be probed/learned."""

        if not host:
            return False
        if host in self._deny_hosts:
            return False
        if host in _LOCAL_NAMES or host.endswith(".localhost"):
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            # Hostname.  Single-label names cannot be expressed in the rule set.
            return "." in host
        return not (
            address.is_loopback
            or address.is_private
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        )

    def _remember_candidate(self, host: str) -> None:
        if host in self._candidates:
            self._candidates.move_to_end(host)
        else:
            self._candidates[host] = None
            while len(self._candidates) > self.max_candidates:
                self._candidates.popitem(last=False)

    def _find_profile(self, key: str):
        try:
            profiles = self.store.list_networks()
        except Exception:
            logger.exception("observer: store.list_networks() failed")
            return None
        for profile in profiles:
            network = getattr(profile, "network", None)
            if network is not None and network.key == key:
                return profile
        return None

    def _duration(self, tracked: _Tracked, now: datetime) -> float:
        start = tracked.started if tracked.started is not None else tracked.first_seen
        return max(0.0, (now - start).total_seconds())

    def _is_suspect(
        self,
        download_bytes: int,
        duration: float,
        *,
        started_known: bool,
        ticks_seen: int,
    ) -> bool:
        if duration > self.suspect_grace_s:
            # Hung: a completed TLS handshake (a few KiB of certificates) still
            # counts as "no payload", but a connection that already moved more
            # than ``suspect_max_download`` is doing real work.
            return download_bytes <= self.suspect_max_download
        if duration < self.short_fail_s:
            # Died fast: only a hard zero-byte failure is evidence; a short
            # transfer that delivered payload is normal request churn.
            return download_bytes <= 0
        if not started_known and ticks_seen <= 1:
            return download_bytes <= self.suspect_max_download
        return False
