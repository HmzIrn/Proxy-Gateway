"""Network identity detection for the Proxy Gateway agent.

The identity of a network is link-layer based (DECISIONS D7), never IP alone::

    key = sha1("kind|identity|gateway_mac|subnet")[:12]

where ``identity`` is:

* Wi-Fi: the SSID when it is visible, otherwise the AP BSSID.  The BSSID is
  deliberately *not* part of the key when an SSID is present, so roaming
  between access points of the same network does not fork a profile (R3).
* Ethernet: the default gateway's MAC address, falling back to the gateway IP
  when the neighbour table has no entry yet.

The subnet is always a normalised CIDR string (e.g. ``10.20.0.0/22``), and
the gateway MAC is always part of the hash, so two different networks that
reuse ``192.168.1.0/24`` still produce different keys.

Reads are debounced: a new :class:`~core.contracts.NetworkId` is only reported
after two consecutive identical samples (``required_samples``), which absorbs
AP roaming and transient adapter state.  A ``None`` sample (no usable uplink)
is debounced the same way, so a single failed read never clears the network.

The OS-facing part is isolated in :class:`WindowsSource`; tests and other
callers can inject any ``source`` callable returning :class:`RawNetInfo`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
from dataclasses import dataclass, replace
from typing import Callable, Sequence

from core.contracts import NetworkId

logger = logging.getLogger(__name__)

_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOTTED_KEY_RE = re.compile(r"[.\s]+")
_WIRELESS_HINTS = ("wi-fi", "wifi", "wireless", "wlan", "802.11", "drahtlos", "wireless lan")
_PHYSICAL_KEY_HINTS = ("physical", "physikalisch", "physique", "fisica", "física", "mac地址")
_DISCONNECTED_STATES = {
    "disconnected",
    "not connected",
    "nicht verbunden",
    "getrennt",
    "deconnecte",
    "déconnecté",
    "desconectado",
    "desconectada",
    "disconnesso",
    "отключено",
    "断开连接",
    "已断开连接",
    "接続されていません",
}

_NETSH_WLAN_ARGS = ["netsh", "wlan", "show", "interfaces"]
_IPCONFIG_ARGS = ["ipconfig", "/all"]
_POWERSHELL_ARGS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]

#: Interface name of the agent's own sing-box TUN adapter (client/config.base.json).
TUN_INTERFACE_NAME = "ProxyGW"
_TUN_INTERFACE_HINTS = ("proxygw", "sing-box", "singbox", "wintun")


def _is_tun_adapter(*names: str | None) -> bool:
    """True when any name/description refers to the agent's own TUN adapter."""

    haystack = " ".join(str(name) for name in names if name).lower()
    return any(hint in haystack for hint in _TUN_INTERFACE_HINTS)


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 |
    Where-Object {
        $_.InterfaceAlias -ne 'ProxyGW' -and
        $_.InterfaceAlias -notlike '*sing-box*' -and
        $_.InterfaceAlias -notlike '*wintun*'
    } |
    Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
if ($null -eq $route) { Write-Output 'null'; exit }
$idx = $route.InterfaceIndex
$addr = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
$dns = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses
$adapter = Get-NetAdapter -InterfaceIndex $idx
$neighbor = Get-NetNeighbor -InterfaceIndex $idx -IPAddress $route.NextHop |
    Select-Object -First 1
[pscustomobject]@{
    gateway         = $route.NextHop
    interface_index = $idx
    interface_name  = $adapter.Name
    interface_desc  = $adapter.InterfaceDescription
    local_ip        = $addr.IPAddress
    prefix_len      = $addr.PrefixLength
    dns             = $dns
    gateway_mac     = $neighbor.LinkLayerAddress
} | ConvertTo-Json -Compress
"""


# ---------------------------------------------------------------------------
# Raw data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RawNetInfo:
    """A snapshot of the uplink, before hashing/debouncing.

    Every field is optional so that a partially readable system still yields a
    useful (if incomplete) snapshot.  ``prefix_len`` is the IPv4 prefix length
    of ``local_ip`` (``/22`` -> ``22``).
    """

    kind: str | None = None  # "wifi" | "ethernet" | None
    ssid: str | None = None
    bssid: str | None = None
    gateway_ip: str | None = None
    gateway_mac: str | None = None
    local_ip: str | None = None
    prefix_len: int | None = None
    dns: tuple[str, ...] = ()
    interface: str | None = None


@dataclass(frozen=True)
class WlanInfo:
    """Result of parsing ``netsh wlan show interfaces``."""

    name: str | None = None
    connected: bool = False
    ssid: str | None = None
    bssid: str | None = None


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def normalize_mac(value: str | None) -> str | None:
    """Return a lower-case, colon-separated MAC address, or ``None``.

    Handles the dash-separated form used by ``arp`` and PowerShell
    (``02-AA-BB-CC-DD-01``) as well as the colon form from ``netsh``.
    """

    if not value:
        return None
    match = _MAC_RE.search(value.strip())
    if match is None:
        return None
    parts = re.split(r"[:-]", match.group(0))
    if len(parts) != 6:
        return None
    mac = ":".join(part.lower() for part in parts)
    if mac in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return None
    return mac


def normalize_ip(value: str | None) -> str | None:
    """Return a canonical IPv4/IPv6 literal, or ``None`` if not an address."""

    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def normalize_dns(values: Sequence[str]) -> tuple[str, ...]:
    """Validate, de-duplicate and order DNS server addresses."""

    seen: dict[str, None] = {}
    for value in values:
        addr = normalize_ip(value)
        if addr is not None:
            seen.setdefault(addr, None)
    return tuple(seen)


def normalize_subnet(local_ip: str, prefix_len: int) -> str | None:
    """Return the normalised network CIDR for ``local_ip/prefix_len``."""

    try:
        network = ipaddress.ip_network(f"{local_ip}/{prefix_len}", strict=False)
    except ValueError:
        return None
    return str(network)


def compute_key(
    kind: str,
    ssid: str | None,
    bssid: str | None,
    gateway_mac: str | None,
    subnet: str,
) -> str:
    """Compute the 12-hex-char network key (DECISIONS D7).

    Composition (documented, deterministic)::

        identity = ssid or bssid or ""            # wifi
                 = gateway_mac or ""              # ethernet (caller passes
                                                  # ssid=bssid=None)
        material = f"{kind}|{identity}|{gateway_mac or ''}|{subnet}"
        key      = sha1(material)[:12]

    The BSSID only participates when no SSID is visible, so roaming across APs
    of one SSID keeps the same key while two networks sharing a subnet but
    using different gateway MACs still differ.
    """

    identity = ssid or bssid or ""
    material = f"{kind}|{identity}|{gateway_mac or ''}|{subnet}"
    return hashlib.sha1(material.encode("utf-8")).hexdigest()[:12]


def _split_kv(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    key, _, value = line.partition(":")
    key = key.strip()
    if not key or _MAC_RE.fullmatch(key):
        return None
    return key, value.strip()


def _parse_wlan_block(lines: Sequence[str]) -> WlanInfo:
    name: str | None = None
    state: str | None = None
    ssid: str | None = None
    bssid: str | None = None
    fallback_bssid: str | None = None

    for line in lines:
        pair = _split_kv(line)
        if pair is None:
            continue
        key, value = pair
        lowered = key.lower()
        if lowered == "name" and name is None:
            name = value or None
        elif lowered == "state" and state is None:
            state = value or None
        elif lowered == "ssid" and ssid is None:
            ssid = value or None
        elif "bssid" in lowered and bssid is None:
            bssid = normalize_mac(value)
        elif (
            fallback_bssid is None
            and _MAC_RE.fullmatch(value)
            and not any(hint in lowered for hint in _PHYSICAL_KEY_HINTS)
        ):
            fallback_bssid = normalize_mac(value)

    bssid = bssid or fallback_bssid
    connected = bool(ssid) or bssid is not None
    if state is not None and state.strip().lower() in _DISCONNECTED_STATES:
        connected = False
    if not connected:
        return WlanInfo(name=name, connected=False, ssid=None, bssid=None)
    return WlanInfo(name=name, connected=True, ssid=ssid, bssid=bssid)


def parse_netsh_wlan(text: str) -> WlanInfo:
    """Parse ``netsh wlan show interfaces`` output.

    Works with multiple interfaces (the first connected block wins), a
    disconnected adapter, no wireless adapter at all, and — best effort — with
    non-English key names: the BSSID is recognised by its MAC-shaped value and
    a missing/unknown state key is treated as "connected when an SSID is
    present".  Unrecognisable output yields a disconnected :class:`WlanInfo`.
    """

    if not text or not text.strip():
        return WlanInfo()

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if re.match(r"^\s*Name\s*:", line, re.IGNORECASE):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)

    if not blocks:
        # No "Name" key (localised output): treat the whole text as one block.
        blocks = [lines]

    parsed = [_parse_wlan_block(block) for block in blocks]
    for info in parsed:
        if info.connected:
            return info
    return parsed[0] if parsed else WlanInfo()


def _prefix_from_mask(mask: str | None) -> int | None:
    if not mask or not _IPV4_RE.match(mask):
        return None
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def _clean_key(key: str) -> str:
    return _DOTTED_KEY_RE.sub(" ", key).strip().lower()


def parse_ipconfig(text: str) -> RawNetInfo:
    """Best-effort fallback parser for ``ipconfig /all`` (English keys).

    Only used when PowerShell is unavailable.  Recognises the English value
    keys; for localised output it falls back to the conventional value order
    (IPv4 address, subnet mask, default gateway) inside an adapter section.
    """

    if not text or not text.strip():
        return RawNetInfo()

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    sections: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        if line[:1] not in (" ", "\t") and line.rstrip().endswith(":"):
            if current:
                sections.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        sections.append(current)

    candidates: list[RawNetInfo] = []
    for section in sections:
        header = section[0].rstrip(":").strip()
        description = ""
        values: list[tuple[str, str]] = []
        dns: list[str] = []
        last_key: str | None = None
        for line in section[1:]:
            pair = _split_kv(line)
            if pair is not None:
                key, value = pair
                last_key = _clean_key(key)
                values.append((last_key, value))
                if last_key == "description":
                    description = value
                if last_key == "dns servers" and value:
                    dns.extend(part.strip() for part in value.split(","))
            elif last_key == "dns servers":
                dns.append(line.strip())

        local_ip: str | None = None
        mask: str | None = None
        gateway: str | None = None
        for key, value in values:
            if key == "ipv4 address" and local_ip is None:
                local_ip = value.split("(")[0].strip()
            elif key == "subnet mask" and mask is None:
                mask = value
            elif key == "default gateway" and gateway is None and value:
                gateway = value.split("(")[0].strip()

        if local_ip is None or not _IPV4_RE.match(local_ip):
            # Positional fallback: first IPv4 value is the address, the first
            # value that is a valid netmask is the mask, the next one after it
            # is the gateway.
            dotted = [
                value.split("(")[0].strip()
                for _, value in values
                if _IPV4_RE.match(value.split("(")[0].strip())
            ]
            if dotted:
                local_ip = dotted[0]
                for candidate in dotted[1:]:
                    if _prefix_from_mask(candidate) is not None:
                        mask = candidate
                        index = dotted.index(candidate)
                        if len(dotted) > index + 1:
                            gateway = dotted[index + 1]
                        break

        if not local_ip or _is_tun_adapter(header, description):
            continue

        prefix_len = _prefix_from_mask(mask)
        haystack = f"{header} {description}".lower()
        kind = "wifi" if any(hint in haystack for hint in _WIRELESS_HINTS) else "ethernet"
        candidates.append(
            RawNetInfo(
                kind=kind,
                local_ip=normalize_ip(local_ip),
                prefix_len=prefix_len,
                gateway_ip=normalize_ip(gateway),
                dns=normalize_dns(dns),
                interface=description or header or None,
            )
        )

    if not candidates:
        return RawNetInfo()
    for candidate in candidates:
        if candidate.gateway_ip is not None:
            return candidate
    return candidates[0]


def parse_arp_gateway(text: str, gateway_ip: str) -> str | None:
    """Extract the MAC for ``gateway_ip`` from ``arp -a`` output."""

    if not text or not gateway_ip:
        return None
    pattern = re.compile(
        rf"^\s*{re.escape(gateway_ip)}\s+({_MAC_RE.pattern})\s+", re.MULTILINE
    )
    match = pattern.search(text)
    return normalize_mac(match.group(1)) if match else None


def build_network_id(raw: RawNetInfo) -> NetworkId | None:
    """Turn a raw snapshot into a debounced-able :class:`NetworkId`.

    Returns ``None`` when there is no usable IPv4 uplink (no gateway, no local
    address, no prefix).
    """

    gateway_ip = normalize_ip(raw.gateway_ip)
    local_ip = normalize_ip(raw.local_ip)
    if gateway_ip is None or local_ip is None or raw.prefix_len is None:
        return None
    subnet = normalize_subnet(local_ip, raw.prefix_len)
    if subnet is None:
        return None

    ssid = raw.ssid.strip() if raw.ssid else None
    bssid = normalize_mac(raw.bssid)
    gateway_mac = normalize_mac(raw.gateway_mac)

    kind = raw.kind
    if kind not in ("wifi", "ethernet"):
        kind = "wifi" if ssid else "ethernet"

    key = compute_key(kind, ssid, bssid, gateway_mac, subnet)
    return NetworkId(
        key=key,
        kind=kind,
        ssid=ssid,
        bssid=bssid,
        gateway_mac=gateway_mac,
        subnet=subnet,
        dns=normalize_dns(raw.dns),
    )


# ---------------------------------------------------------------------------
# Windows raw source
# ---------------------------------------------------------------------------


def _decode_output(data: bytes) -> str:
    if not data:
        return ""
    for encoding in ("utf-8", "utf-16-le", "cp1252"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _run_command(args: Sequence[str], timeout: float = 10.0) -> str | None:
    """Run a command, returning decoded stdout or ``None`` on any failure."""

    kwargs: dict[str, object] = {
        "capture_output": True,
        "timeout": timeout,
        "check": False,
    }
    if os.name == "nt":  # pragma: no cover - exercised on Windows only
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(list(args), **kwargs)  # type: ignore[arg-type]
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("command %s failed: %s", args, exc)
        return None
    if result.returncode != 0 and not result.stdout:
        return None
    return _decode_output(result.stdout)


class WindowsSource:
    """Default :class:`RawNetInfo` source for Windows.

    Reads the default IPv4 route, its adapter, address/prefix and DNS servers
    via PowerShell (locale-independent property names), the Wi-Fi SSID/BSSID
    via ``netsh wlan show interfaces`` and the gateway MAC via
    ``Get-NetNeighbor`` with an ``arp -a`` fallback.  ``ipconfig /all`` is the
    fallback when PowerShell is unavailable.

    The ``runner`` argument is injectable for tests: it takes an argv sequence
    and returns decoded stdout (or ``None``).
    """

    def __init__(self, runner: Callable[[Sequence[str]], str | None] | None = None) -> None:
        self._run = runner or _run_command
        self._mac_cache: dict[str, str] = {}

    def _resolve_mac(self, gateway_ip: str | None) -> str | None:
        """Gateway MAC via ``arp -a``; prime a stale ARP entry with one ping.

        ARP entries for an idle IPv4 gateway can go stale (especially on an
        IPv6-active network), which would otherwise make ``gateway_mac`` null
        and yield a different network key.  A single 500 ms ping refreshes the
        neighbour cache; the last successfully resolved MAC per gateway IP is
        also cached for this source instance.
        """

        ip = normalize_ip(gateway_ip)
        if ip is None:
            return None
        mac = parse_arp_gateway(self._run(["arp", "-a", ip]) or "", ip)
        if mac is None and ip not in self._mac_cache:
            # Best effort: refresh the ARP entry by sending one tiny IPv4 packet.
            self._run(["ping", "-n", "1", "-w", "500", ip])
            mac = parse_arp_gateway(self._run(["arp", "-a", ip]) or "", ip)
        if mac is not None:
            self._mac_cache[ip] = mac
            return mac
        return self._mac_cache.get(ip)

    def __call__(self) -> RawNetInfo:
        """Allow a :class:`WindowsSource` instance to be used as a source callable."""

        return self.read()

    def read(self) -> RawNetInfo:
        wlan = parse_netsh_wlan(self._run(_NETSH_WLAN_ARGS) or "")
        raw = self._read_powershell()
        if raw is not None and _is_tun_adapter(raw.interface):
            # The agent's own TUN adapter must never masquerade as the uplink.
            logger.debug("ignoring own tunnel adapter %r as default route", raw.interface)
            raw = None

        if raw is None:
            logger.debug("PowerShell route query failed; falling back to ipconfig")
            raw = parse_ipconfig(self._run(_IPCONFIG_ARGS) or "")
            if raw.gateway_ip:
                mac = self._resolve_mac(raw.gateway_ip)
                if mac:
                    raw = replace(raw, gateway_mac=mac)

        kind = "wifi" if _is_wireless_interface(raw, wlan) else "ethernet"
        if not wlan.connected or kind != "wifi":
            # Keep the physical kind, but never attach a stale/mismatched SSID/BSSID
            # (e.g. Wi-Fi associated while the default route is Ethernet).
            return replace(raw, kind=kind, ssid=None, bssid=None)
        return replace(raw, kind=kind, ssid=wlan.ssid, bssid=wlan.bssid)

    def _read_powershell(self) -> RawNetInfo | None:
        output = self._run([*_POWERSHELL_ARGS, _POWERSHELL_SCRIPT])
        if not output or not output.strip():
            return None
        try:
            payload = json.loads(output)
        except json.JSONDecodeError:
            logger.debug("PowerShell returned non-JSON output")
            return None
        if not isinstance(payload, dict):
            return None

        dns_value = payload.get("dns") or []
        if isinstance(dns_value, str):
            dns_value = [dns_value]
        prefix = payload.get("prefix_len")
        try:
            prefix_len = int(prefix) if prefix is not None else None
        except (TypeError, ValueError):
            prefix_len = None

        gateway_mac = normalize_mac(payload.get("gateway_mac"))
        gateway_ip = normalize_ip(payload.get("gateway"))
        if gateway_mac is None and gateway_ip:
            gateway_mac = self._resolve_mac(gateway_ip)
        elif gateway_mac is not None and gateway_ip:
            self._mac_cache[gateway_ip] = gateway_mac

        name = payload.get("interface_name") or payload.get("interface_desc")
        return RawNetInfo(
            gateway_ip=gateway_ip,
            gateway_mac=gateway_mac,
            local_ip=normalize_ip(payload.get("local_ip")),
            prefix_len=prefix_len,
            dns=normalize_dns(dns_value),
            interface=name,
        )


def _is_wireless_interface(raw: RawNetInfo, wlan: WlanInfo) -> bool:
    """Decide whether the default-route adapter is the wireless one."""

    if raw.interface and wlan.name:
        if raw.interface.strip().lower() == wlan.name.strip().lower():
            return True
    haystack = f"{raw.interface or ''}".lower()
    if any(hint in haystack for hint in _WIRELESS_HINTS):
        return True
    # PowerShell could not name the adapter (e.g. Get-NetAdapter unavailable):
    # if the WLAN is connected, assume the default route is the WLAN.
    return raw.interface is None


# ---------------------------------------------------------------------------
# Public detector
# ---------------------------------------------------------------------------


class NetworkDetector:
    """Debounced :class:`~core.contracts.NetworkDetector` implementation.

    Parameters
    ----------
    source:
        Callable returning :class:`RawNetInfo`.  Defaults to
        :class:`WindowsSource`.  Tests inject fixtures here.
    required_samples:
        Number of identical consecutive reads required before a candidate is
        reported.  Defaults to 2 (DECISIONS D7).

    ``current()`` is safe to call from multiple threads; it never raises for
    transient OS failures (a failed read is treated as a ``None`` sample).
    """

    def __init__(
        self,
        source: Callable[[], RawNetInfo] | None = None,
        *,
        required_samples: int = 2,
    ) -> None:
        if required_samples < 1:
            raise ValueError("required_samples must be >= 1")
        self._source = source or WindowsSource()
        self._required = required_samples
        self._lock = threading.Lock()
        self._candidate: NetworkId | None = None
        self._streak = 0
        self._confirmed: NetworkId | None = None

    def current(self) -> NetworkId | None:
        """Return the debounced current network, or ``None`` with no uplink."""

        with self._lock:
            try:
                candidate = build_network_id(self._source())
            except Exception:  # pragma: no cover - defensive, OS callable
                logger.exception("network identity read failed")
                candidate = None

            if candidate == self._candidate:
                self._streak += 1
            else:
                self._candidate = candidate
                self._streak = 1

            if self._streak >= self._required:
                if candidate != self._confirmed:
                    logger.info(
                        "network confirmed: key=%s kind=%s ssid=%s subnet=%s",
                        candidate.key if candidate else None,
                        candidate.kind if candidate else None,
                        candidate.ssid if candidate else None,
                        candidate.subnet if candidate else None,
                    )
                self._confirmed = candidate
            return self._confirmed
