"""Frozen interfaces for the Proxy Gateway agent.

Owned by the orchestrator. Do not edit from lanes. Any lane may *add* helper
functions in its own modules; changing a signature here requires approval.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, Sequence

# "timeout" covers the silent-drop behaviour measured on Campus-WiFi (handshake or
# first read hangs). "ok" means a completed TLS handshake AND >= 1 byte read.
Verdict = str  # Literal["ok", "timeout", "reset", "dns_bad", "tls_error", "unreachable"]

# Classification for a host.
#   clean        direct works
#   sni-drop     direct TLS handshake / read hangs, proxy works (Campus-WiFi behaviour)
#   sni-reset    direct connection reset during handshake, proxy works
#   ip-blackhole direct TCP connect fails/timeouts, proxy works
#   dns-poisoned router DNS answer disagrees with DoH-through-tunnel, proxy works
#   unknown      both direct and proxy fail
Method = str  # Literal["clean", "sni-drop", "sni-reset", "ip-blackhole", "dns-poisoned", "unknown", "manual"]

EngineState = str  # Literal["starting", "idle", "learning", "active", "paused", "vm-down", "error"]


@dataclass(frozen=True)
class NetworkId:
    key: str  # sha1("wifi|ssid|gateway_mac|subnet")[:12] or sha1("ethernet|gateway_mac|subnet")[:12]
    kind: str  # "wifi" | "ethernet"
    ssid: str | None
    bssid: str | None
    gateway_mac: str | None
    subnet: str
    dns: tuple[str, ...]


@dataclass
class DomainRecord:
    blocked: bool
    confidence: float  # 0.0 .. 1.0
    method: Method
    direct_ok: int = 0
    direct_fail: int = 0
    proxy_ok: int = 0
    proxy_fail: int = 0
    resolved_direct: list[str] = field(default_factory=list)
    resolved_proxy: list[str] = field(default_factory=list)
    last_checked: str = ""  # ISO8601 UTC
    ttl: int = 3600


@dataclass
class NetworkProfile:
    schema: int
    network: NetworkId
    label: str
    first_seen: str
    last_seen: str
    domains: dict[str, DomainRecord]
    whitelist: set[str]
    ip_blackhole: list[str]


@dataclass
class ProbeResult:
    host: str
    direct: Verdict
    proxy: Verdict
    rtt_direct_ms: int | None
    rtt_proxy_ms: int | None
    method: Method
    resolved_direct: list[str]
    resolved_proxy: list[str]


@dataclass
class ConnSnapshot:
    id: str
    host: str | None  # from SNI / Host sniffing
    chains: list[str]  # e.g. ["vm"] or ["direct"]
    download: int
    upload: int
    started: str
    process: str | None


@dataclass
class Health:
    vm_reachable: bool
    rtt_ms: int | None
    last_check: str


class NetworkDetector(Protocol):
    def current(self) -> NetworkId | None: ...


class Store(Protocol):
    def load(self, net: NetworkId) -> NetworkProfile: ...
    def save(self, profile: NetworkProfile) -> None: ...
    def record(self, net_key: str, host: str, rec: DomainRecord) -> None: ...
    def forget(self, net_key: str, host: str) -> None: ...
    def blocked_hosts(self, net_key: str) -> set[str]: ...
    def whitelist(self, net_key: str) -> set[str]: ...
    def add_whitelist(self, net_key: str, host: str) -> None: ...
    def remove_whitelist(self, net_key: str, host: str) -> None: ...
    def list_networks(self) -> list[NetworkProfile]: ...


class Prober(Protocol):
    async def probe(self, host: str) -> ProbeResult: ...
    async def probe_many(self, hosts: Sequence[str]) -> list[ProbeResult]: ...
    async def sweep_stale(self, net_key: str, older_than_s: int) -> list[ProbeResult]: ...


class RuleSetWriter(Protocol):
    def write(self, net_key: str, blocked: set[str]) -> Path: ...


class SingBoxController(Protocol):
    def start(self, net_key: str) -> None: ...
    def stop(self) -> None: ...
    def reload(self) -> None: ...
    def health(self) -> Health: ...
    def connections(self) -> list[ConnSnapshot]: ...


class Engine(Protocol):
    """Single facade the UI talks to."""

    state: EngineState

    def pause(self) -> None: ...
    def resume(self) -> None: ...
    def force_proxy(self, host: str) -> None: ...
    def never_proxy(self, host: str) -> None: ...
    def reload_rules(self) -> None: ...
    def restart_tunnel(self) -> None: ...
    def current_network(self) -> NetworkId | None: ...
    def blocked_count(self) -> int: ...
