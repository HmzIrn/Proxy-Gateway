"""In-memory fakes for the frozen contracts. Tests must never touch the real network."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from core.contracts import (
    ConnSnapshot,
    DomainRecord,
    Health,
    NetworkId,
    NetworkProfile,
    ProbeResult,
)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class FakeClock:
    def __init__(self, start: str = "2026-12-17T00:00:00Z") -> None:
        self.t = start

    def now(self) -> str:
        return self.t

    def advance(self, seconds: int = 1) -> str:
        base = datetime.fromisoformat(self.t.replace("Z", "+00:00"))
        from datetime import timedelta

        self.t = (base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.t


class FakeDetector:
    def __init__(self, net: NetworkId | None = None) -> None:
        self.net = net
        self.calls = 0

    def current(self) -> NetworkId | None:
        self.calls += 1
        return self.net


class FakeStore:
    """Minimal in-memory Store; mirrors the semantics lanes must implement."""

    def __init__(self) -> None:
        self.profiles: dict[str, NetworkProfile] = {}
        self.writes: list[str] = []

    def load(self, net: NetworkId) -> NetworkProfile:
        if net.key not in self.profiles:
            ts = now_iso()
            self.profiles[net.key] = NetworkProfile(
                schema=1,
                network=net,
                label=net.ssid or net.kind,
                first_seen=ts,
                last_seen=ts,
                domains={},
                whitelist=set(),
                ip_blackhole=[],
            )
        return self.profiles[net.key]

    def save(self, profile: NetworkProfile) -> None:
        self.profiles[profile.network.key] = profile
        self.writes.append(profile.network.key)

    def record(self, net_key: str, host: str, rec: DomainRecord) -> None:
        prof = self.profiles[net_key]
        prof.domains[host] = rec
        prof.last_seen = now_iso()
        self.writes.append(net_key)

    def forget(self, net_key: str, host: str) -> None:
        self.profiles[net_key].domains.pop(host, None)

    def blocked_hosts(self, net_key: str) -> set[str]:
        p = self.profiles[net_key]
        return {h for h, r in p.domains.items() if r.blocked and h not in p.whitelist}

    def whitelist(self, net_key: str) -> set[str]:
        return set(self.profiles[net_key].whitelist)

    def add_whitelist(self, net_key: str, host: str) -> None:
        self.profiles[net_key].whitelist.add(host)

    def remove_whitelist(self, net_key: str, host: str) -> None:
        self.profiles[net_key].whitelist.discard(host)

    def list_networks(self) -> list[NetworkProfile]:
        return list(self.profiles.values())


class FakeProber:
    def __init__(self) -> None:
        self.results: dict[str, ProbeResult] = {}
        self.calls: list[str] = []

    def set(self, host: str, direct: str, proxy: str, method: str) -> None:
        self.results[host] = ProbeResult(
            host=host,
            direct=direct,
            proxy=proxy,
            rtt_direct_ms=50 if direct == "ok" else None,
            rtt_proxy_ms=90 if proxy == "ok" else None,
            method=method,
            resolved_direct=[],
            resolved_proxy=[],
        )

    async def probe(self, host: str) -> ProbeResult:
        self.calls.append(host)
        return self.results.get(
            host,
            ProbeResult(host, "timeout", "timeout", None, None, "unknown", [], []),
        )

    async def probe_many(self, hosts):
        return [await self.probe(h) for h in hosts]

    async def sweep_stale(self, net_key: str, older_than_s: int):
        return []


class FakeRuleSetWriter:
    def __init__(self, root: Path | None = None) -> None:
        self.written: dict[str, set[str]] = {}

    def write(self, net_key: str, blocked: set[str]) -> Path:
        self.written[net_key] = set(blocked)
        return Path(f"rules/{net_key}.json")


class FakeSingBox:
    def __init__(self) -> None:
        self.started_with: list[str] = []
        self.running = False
        self.reloads = 0
        self.stops = 0
        self.conns: list[ConnSnapshot] = []
        self._health = Health(vm_reachable=True, rtt_ms=48, last_check=now_iso())

    def start(self, net_key: str) -> None:
        self.started_with.append(net_key)
        self.running = True

    def stop(self) -> None:
        self.running = False
        self.stops += 1

    def reload(self) -> None:
        self.reloads += 1

    def health(self) -> Health:
        return self._health

    def connections(self) -> list[ConnSnapshot]:
        return list(self.conns)


class FakeEngine:
    """UI-side fake implementing the Engine protocol."""

    def __init__(self) -> None:
        self.state = "idle"
        self.forced: list[str] = []
        self.never: list[str] = []
        self.net: NetworkId | None = None
        self.rules_reloaded = 0
        self.restarts = 0

    def pause(self) -> None:
        self.state = "paused"

    def resume(self) -> None:
        self.state = "idle"

    def force_proxy(self, host: str) -> None:
        self.forced.append(host)

    def never_proxy(self, host: str) -> None:
        self.never.append(host)

    def reload_rules(self) -> None:
        self.rules_reloaded += 1

    def restart_tunnel(self) -> None:
        self.restarts += 1

    def current_network(self) -> NetworkId | None:
        return self.net

    def blocked_count(self) -> int:
        return 0


CAMPUS_WIFI = NetworkId(
    key="cafe00000001",
    kind="wifi",
    ssid="Campus-WiFi",
    bssid="02:aa:bb:cc:dd:ae",
    gateway_mac="02:aa:bb:cc:dd:01",
    subnet="10.20.0.0/22",
    dns=("10.20.0.53", "8.8.8.8"),
)
