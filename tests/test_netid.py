"""Offline tests for :mod:`core.netid` using real captures from this laptop.

The ``NETSH_*`` / ``IPCONFIG_ALL`` / ``ARP_GATEWAY`` constants are verbatim
outputs captured on 2026-12-17 while attached to Campus-WiFi (SSID ``Campus-WiFi``,
AP BSSID ``02:aa:bb:cc:dd:eb``, ``10.20.0.225/22``, gateway
``10.20.3.254`` / ``02:aa:bb:cc:dd:01``, DNS ``10.20.0.53, 8.8.8.8``).
No test here touches the network.
"""

from __future__ import annotations

import hashlib

from core.contracts import NetworkId
from core.netid import (
    NetworkDetector,
    RawNetInfo,
    build_network_id,
    compute_key,
    normalize_mac,
    parse_arp_gateway,
    parse_ipconfig,
    parse_netsh_wlan,
)

LIVE_SSID = "Campus-WiFi"
LIVE_BSSID = "02:aa:bb:cc:dd:eb"
LIVE_GATEWAY = "10.20.3.254"
LIVE_GATEWAY_MAC = "02:aa:bb:cc:dd:01"
LIVE_LOCAL_IP = "10.20.0.225"
LIVE_DNS = ("10.20.0.53", "8.8.8.8")

NETSH_CONNECTED = """
There is 1 interface on the system: 

    Name                   : WiFi
    Description            : Intel(R) Dual Band Wireless-AC 8265
    GUID                   : aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee
    Physical address       : 02:11:22:33:44:55
    Interface type         : Primary
    State                  : connected
    SSID                   : Campus-WiFi
    AP BSSID               : 02:aa:bb:cc:dd:eb
    Band                   : 2.4 GHz
    Channel                : 11
    Network type           : Infrastructure
    Radio type             : 802.11n
    Authentication         : Open
    Cipher                 : None
    Connection mode        : Auto Connect
    Receive rate (Mbps)    : 144.4
    Transmit rate (Mbps)   : 144.4
    Signal                 : 91% 
    Rssi                   : -55
    Profile                : Campus-WiFi 
    QoS MSCS Configured         : 0
    QoS Map Configured          : 0
    QoS Map Allowed by Policy   : 0
"""

NETSH_DISCONNECTED = """
There is 1 interface on the system: 

    Name                   : WiFi
    Description            : Intel(R) Dual Band Wireless-AC 8265
    GUID                   : aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee
    Physical address       : 02:11:22:33:44:55
    Interface type         : Primary
    State                  : disconnected
    Radio status           : Hardware On

    Hosted network status  : Not available
"""

NETSH_NO_ADAPTER = "There is no wireless interface on the system.\n"

NETSH_LOCALIZED = """
Es ist 1 Schnittstelle auf dem System vorhanden:

    Name                   : WiFi
    Beschreibung           : Intel(R) Dual Band Wireless-AC 8265
    Status                 : Verbunden
    Netzwerkname           : Campus-WiFi
    Zugriffspunkt BSSID    : 02:aa:bb:cc:dd:eb
"""

IPCONFIG_ALL = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : TESTHOST
   Primary Dns Suffix  . . . . . . . : 
   Node Type . . . . . . . . . . . . : Hybrid
   IP Routing Enabled. . . . . . . . : No
   WINS Proxy Enabled. . . . . . . . : No

Wireless LAN adapter Local Area Connection* 1:

   Media State . . . . . . . . . . . : Media disconnected
   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Microsoft Wi-Fi Direct Virtual Adapter
   Physical Address. . . . . . . . . : 02-11-22-33-44-56
   DHCP Enabled. . . . . . . . . . . : Yes
   Autoconfiguration Enabled . . . . : Yes

Wireless LAN adapter WiFi:

   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Intel(R) Dual Band Wireless-AC 8265
   Physical Address. . . . . . . . . : 02-11-22-33-44-55
   DHCP Enabled. . . . . . . . . . . : Yes
   Autoconfiguration Enabled . . . . : Yes
   Link-local IPv6 Address . . . . . : fe80::200:ff:fe00:1%19(Preferred) 
   IPv4 Address. . . . . . . . . . . : 10.20.0.225(Preferred) 
   Subnet Mask . . . . . . . . . . . : 255.255.252.0
   Lease Obtained. . . . . . . . . . : Thursday, 17 December 2026 3:58:01 pm
   Lease Expires . . . . . . . . . . : Thursday, 17 December 2026 6:13:12 pm
   Default Gateway . . . . . . . . . : 10.20.3.254
   DHCP Server . . . . . . . . . . . : 10.20.3.1
   DHCPv6 IAID . . . . . . . . . . . : 123456789
   DHCPv6 Client DUID. . . . . . . . : 00-01-00-01-00-00-00-00-02-11-22-33-44-55
   DNS Servers . . . . . . . . . . . : 10.20.0.53
                                       8.8.8.8
   NetBIOS over Tcpip. . . . . . . . : Enabled

Ethernet adapter vEthernet (WSL (Hyper-V firewall)):

   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   Physical Address. . . . . . . . . : 02-00-00-00-00-99
   DHCP Enabled. . . . . . . . . . . : No
   Autoconfiguration Enabled . . . . : Yes
   Link-local IPv6 Address . . . . . : fe80::200:ff:fe00:2%35(Preferred) 
   IPv4 Address. . . . . . . . . . . : 192.168.240.1(Preferred) 
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 
   DHCPv6 IAID . . . . . . . . . . . : 987654321
   DHCPv6 Client DUID. . . . . . . . : 00-01-00-01-00-00-00-00-02-11-22-33-44-55
   NetBIOS over Tcpip. . . . . . . . : Enabled
"""

ARP_GATEWAY = """
Interface: 10.20.0.225 --- 0x13
  Internet Address      Physical Address      Type
  10.20.3.254         02-aa-bb-cc-dd-01     dynamic   
"""


def live_raw() -> RawNetInfo:
    """The snapshot the Windows source is expected to produce here."""

    return RawNetInfo(
        kind="wifi",
        ssid=LIVE_SSID,
        bssid=LIVE_BSSID,
        gateway_ip=LIVE_GATEWAY,
        gateway_mac=LIVE_GATEWAY_MAC,
        local_ip=LIVE_LOCAL_IP,
        prefix_len=22,
        dns=LIVE_DNS,
        interface="WiFi",
    )


class SequenceSource:
    """Callable source returning scripted snapshots (last one repeats)."""

    def __init__(self, items: list[RawNetInfo | None]) -> None:
        self.items = list(items)
        self.calls = 0

    def __call__(self) -> RawNetInfo | None:
        index = min(self.calls, len(self.items) - 1)
        self.calls += 1
        return self.items[index]


# ---------------------------------------------------------------------------
# netsh parsing
# ---------------------------------------------------------------------------


def test_parse_netsh_connected() -> None:
    info = parse_netsh_wlan(NETSH_CONNECTED)
    assert info.connected is True
    assert info.ssid == "Campus-WiFi"
    assert info.bssid == "02:aa:bb:cc:dd:eb"
    assert info.name == "WiFi"


def test_parse_netsh_disconnected() -> None:
    info = parse_netsh_wlan(NETSH_DISCONNECTED)
    assert info.connected is False
    assert info.ssid is None
    assert info.bssid is None
    assert info.name == "WiFi"


def test_parse_netsh_no_adapter() -> None:
    info = parse_netsh_wlan(NETSH_NO_ADAPTER)
    assert info.connected is False
    assert info.ssid is None and info.bssid is None


def test_parse_netsh_localized_keys() -> None:
    info = parse_netsh_wlan(NETSH_LOCALIZED)
    assert info.connected is True
    assert info.ssid is None  # localised SSID key is not recognised
    assert info.bssid == "02:aa:bb:cc:dd:eb"  # MAC-shaped value fallback


def test_parse_netsh_garbage_is_disconnected() -> None:
    assert parse_netsh_wlan("something unexpected").connected is False
    assert parse_netsh_wlan("").connected is False


# ---------------------------------------------------------------------------
# ipconfig / arp fallback parsing
# ---------------------------------------------------------------------------


def test_parse_ipconfig_selects_default_route_adapter() -> None:
    raw = parse_ipconfig(IPCONFIG_ALL)
    assert raw.local_ip == LIVE_LOCAL_IP
    assert raw.prefix_len == 22
    assert raw.gateway_ip == LIVE_GATEWAY
    assert raw.dns == LIVE_DNS
    assert raw.kind == "wifi"


def test_parse_arp_gateway() -> None:
    assert parse_arp_gateway(ARP_GATEWAY, LIVE_GATEWAY) == LIVE_GATEWAY_MAC
    assert parse_arp_gateway(ARP_GATEWAY, "10.0.0.1") is None
    assert parse_arp_gateway("", LIVE_GATEWAY) is None


def test_normalize_mac() -> None:
    assert normalize_mac("02-AA-BB-CC-DD-01") == "02:aa:bb:cc:dd:01"
    assert normalize_mac("02:aa:bb:cc:dd:eb") == "02:aa:bb:cc:dd:eb"
    assert normalize_mac("00-00-00-00-00-00") is None
    assert normalize_mac("not a mac") is None
    assert normalize_mac(None) is None


# ---------------------------------------------------------------------------
# NetworkId construction
# ---------------------------------------------------------------------------


def test_build_network_id_matches_recon() -> None:
    net = build_network_id(live_raw())
    assert isinstance(net, NetworkId)
    assert net.kind == "wifi"
    assert net.ssid == LIVE_SSID
    assert net.bssid == LIVE_BSSID
    assert net.gateway_mac == LIVE_GATEWAY_MAC
    assert net.subnet == "10.20.0.0/22"
    assert net.dns == LIVE_DNS
    assert len(net.key) == 12
    int(net.key, 16)  # hex


def test_key_composition_is_documented_hash() -> None:
    expected = hashlib.sha1(
        b"wifi|Campus-WiFi|02:aa:bb:cc:dd:01|10.20.0.0/22"
    ).hexdigest()[:12]
    assert (
        compute_key("wifi", LIVE_SSID, LIVE_BSSID, LIVE_GATEWAY_MAC, "10.20.0.0/22")
        == expected
    )


def test_same_subnet_different_gateway_mac_gets_different_key() -> None:
    first = build_network_id(
        RawNetInfo(
            kind="ethernet",
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
            local_ip="192.168.1.10",
            prefix_len=24,
            dns=("192.168.1.1",),
        )
    )
    second = build_network_id(
        RawNetInfo(
            kind="ethernet",
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:02",
            local_ip="192.168.1.10",
            prefix_len=24,
            dns=("192.168.1.1",),
        )
    )
    assert first is not None and second is not None
    assert first.subnet == second.subnet == "192.168.1.0/24"
    assert first.key != second.key


def test_bssid_roaming_keeps_key_but_updates_fields() -> None:
    roam = RawNetInfo(
        kind="wifi",
        ssid=LIVE_SSID,
        bssid="02:aa:bb:cc:dd:ae",  # recon capture from a different AP
        gateway_ip=LIVE_GATEWAY,
        gateway_mac=LIVE_GATEWAY_MAC,
        local_ip=LIVE_LOCAL_IP,
        prefix_len=22,
        dns=LIVE_DNS,
    )
    a = build_network_id(live_raw())
    b = build_network_id(roam)
    assert a is not None and b is not None
    assert a.key == b.key
    assert a.bssid != b.bssid


def test_ethernet_identity_uses_gateway_mac() -> None:
    net = build_network_id(
        RawNetInfo(
            kind="ethernet",
            gateway_ip="10.0.0.1",
            gateway_mac="AA-BB-CC-DD-EE-FF",
            local_ip="10.0.0.50",
            prefix_len=24,
            dns=("10.0.0.1", "1.1.1.1"),
            interface="Ethernet",
        )
    )
    assert net is not None
    assert net.kind == "ethernet"
    assert net.ssid is None and net.bssid is None
    assert net.gateway_mac == "aa:bb:cc:dd:ee:ff"
    assert net.subnet == "10.0.0.0/24"
    assert net.dns == ("10.0.0.1", "1.1.1.1")


def test_subnet_normalization_and_invalid_uplink() -> None:
    net = build_network_id(
        RawNetInfo(
            kind="wifi",
            ssid="Home",
            gateway_ip="10.1.2.1",
            gateway_mac="aa:bb:cc:dd:ee:ff",
            local_ip="10.1.2.77",
            prefix_len=24,
        )
    )
    assert net is not None and net.subnet == "10.1.2.0/24"

    assert build_network_id(RawNetInfo(ssid="Home")) is None
    assert (
        build_network_id(RawNetInfo(local_ip="10.0.0.5", prefix_len=24))
        is None
    )


# ---------------------------------------------------------------------------
# Debounce
# ---------------------------------------------------------------------------


def test_debounce_requires_two_identical_reads() -> None:
    detector = NetworkDetector(SequenceSource([live_raw()]))
    assert detector.current() is None
    first = detector.current()
    assert first is not None and first.ssid == LIVE_SSID
    assert detector.current() == first


def test_debounce_resets_on_change() -> None:
    other = RawNetInfo(
        kind="wifi",
        ssid="HomeNet",
        bssid="aa:bb:cc:dd:ee:ff",
        gateway_ip="192.168.0.1",
        gateway_mac="11:22:33:44:55:66",
        local_ip="192.168.0.20",
        prefix_len=24,
        dns=("192.168.0.1",),
    )
    source = SequenceSource([live_raw(), live_raw(), other, other])
    detector = NetworkDetector(source)

    assert detector.current() is None
    campus = detector.current()
    assert campus is not None and campus.ssid == LIVE_SSID

    assert detector.current() == campus  # one HomeNet sample: still campus
    home = detector.current()
    assert home is not None and home.ssid == "HomeNet"
    assert home.key != campus.key


def test_debounce_none_needs_two_reads_and_clears() -> None:
    source = SequenceSource([live_raw(), live_raw(), None, None])
    detector = NetworkDetector(source)

    detector.current()
    net = detector.current()
    assert net is not None
    assert detector.current() == net  # first None keeps last confirmed
    assert detector.current() is None  # second None clears


def test_detector_satisfies_protocol_shape() -> None:
    detector = NetworkDetector(SequenceSource([live_raw()]))
    assert hasattr(detector, "current")
    assert callable(detector.current)


def test_default_windows_source_is_callable_without_io() -> None:
    # Constructing the detector must not touch the network; only current() reads.
    from core.netid import WindowsSource

    source = WindowsSource(runner=lambda argv: None)
    assert callable(source)
    assert source().gateway_ip is None
    detector = NetworkDetector()
    assert callable(detector._source)  # noqa: SLF001 - regression guard


# Key captured live on Campus-WiFi on 2026-12-17.
LIVE_KEY = "dd115d21b63d"


def _fake_runner(powershell_json: str | None):
    def runner(argv: object) -> str | None:
        args = list(argv)  # type: ignore[arg-type]
        if args and args[0] == "powershell":
            return powershell_json
        if args[:2] == ["netsh", "wlan"]:
            return NETSH_CONNECTED
        if args[:2] == ["arp", "-a"]:
            return ARP_GATEWAY
        if args and args[0] == "ipconfig":
            return IPCONFIG_ALL
        return None

    return runner


def test_windows_source_powershell_path_matches_live_key() -> None:
    import json

    from core.netid import WindowsSource

    payload = json.dumps(
        {
            "gateway": LIVE_GATEWAY,
            "interface_index": 19,
            "interface_name": "WiFi",
            "interface_desc": "Intel(R) Dual Band Wireless-AC 8265",
            "local_ip": LIVE_LOCAL_IP,
            "prefix_len": 22,
            "dns": ["10.20.0.53", "8.8.8.8"],
            "gateway_mac": "02-AA-BB-CC-DD-01",
        }
    )
    source = WindowsSource(runner=_fake_runner(payload))
    raw = source.read()
    assert raw.kind == "wifi"
    assert raw.ssid == LIVE_SSID and raw.bssid == LIVE_BSSID
    assert raw.gateway_mac == LIVE_GATEWAY_MAC
    assert raw.dns == LIVE_DNS
    net = build_network_id(raw)
    assert net == build_network_id(live_raw())
    assert net is not None and net.key == LIVE_KEY


def test_windows_source_falls_back_to_ipconfig_and_arp() -> None:
    import json

    from core.netid import WindowsSource

    # PowerShell missing the neighbour entry still resolves the MAC via arp.
    payload = json.dumps(
        {
            "gateway": LIVE_GATEWAY,
            "interface_name": "WiFi",
            "local_ip": LIVE_LOCAL_IP,
            "prefix_len": 22,
            "dns": ["10.20.0.53", "8.8.8.8"],
            "gateway_mac": None,
        }
    )
    raw = WindowsSource(runner=_fake_runner(payload)).read()
    assert raw.gateway_mac == LIVE_GATEWAY_MAC
    assert build_network_id(raw).key == LIVE_KEY  # type: ignore[union-attr]

    # No PowerShell at all -> ipconfig + arp fallback, same result.
    raw = WindowsSource(runner=_fake_runner(None)).read()
    net = build_network_id(raw)
    assert net is not None
    assert net.kind == "wifi" and net.ssid == LIVE_SSID
    assert net.gateway_mac == LIVE_GATEWAY_MAC
    assert net.subnet == "10.20.0.0/22"
    assert net.key == LIVE_KEY


def test_windows_source_resolves_stale_arp_by_priming_ping() -> None:
    """A stale/empty ARP entry must not yield a MAC-less (different) network key."""

    import json

    from core.netid import WindowsSource

    payload = json.dumps(
        {
            "gateway": LIVE_GATEWAY,
            "interface_name": "WiFi",
            "local_ip": LIVE_LOCAL_IP,
            "prefix_len": 22,
            "dns": ["10.20.0.53", "8.8.8.8"],
            "gateway_mac": None,
        }
    )
    calls: list[list[str]] = []
    state = {"pinged": False}

    def runner(argv: object) -> str | None:
        args = list(argv)  # type: ignore[arg-type]
        calls.append(args)
        if args and args[0] == "powershell":
            return payload
        if args[:2] == ["netsh", "wlan"]:
            return NETSH_CONNECTED
        if args[:2] == ["arp", "-a"]:
            return ARP_GATEWAY if state["pinged"] else ""
        if args and args[0] == "ping":
            assert args[-1] == LIVE_GATEWAY
            state["pinged"] = True
            return ""
        return None

    source = WindowsSource(runner=runner)
    raw = source.read()
    assert raw.gateway_mac == LIVE_GATEWAY_MAC
    assert any(args[0] == "ping" for args in calls)
    assert build_network_id(raw).key == LIVE_KEY  # type: ignore[union-attr]

    # Once learned, the MAC is cached for the source instance even if a later
    # read still sees an empty ARP table (no second ping needed).
    state["pinged"] = False
    calls.clear()
    raw2 = source.read()
    assert raw2.gateway_mac == LIVE_GATEWAY_MAC
    assert not any(args[0] == "ping" for args in calls)


def test_tun_adapter_is_ignored_as_default_route() -> None:
    """Once sing-box creates ProxyGW, netid must keep the physical uplink."""

    import json

    from core.netid import (
        _POWERSHELL_SCRIPT,
        WindowsSource,
        parse_ipconfig,
    )

    # The PowerShell route query must exclude the agent's own tunnel adapter.
    assert "$_.InterfaceAlias -ne 'ProxyGW'" in _POWERSHELL_SCRIPT

    # ipconfig fallback: a ProxyGW section ahead of the real adapter is skipped.
    ipconfig_text = (
        "Windows IP Configuration\n"
        "\n"
        "Unknown adapter ProxyGW:\n"
        "\n"
        "   Connection-specific DNS Suffix  . :\n"
        "   Description . . . . . . . . . . . : sing-box\n"
        "   IPv4 Address. . . . . . . . . . . : 172.19.0.1\n"
        "   Subnet Mask . . . . . . . . . . . : 255.255.255.255\n"
        "   Default Gateway . . . . . . . . . :\n"
        "\n"
        "Wireless LAN adapter Wi-Fi:\n"
        "\n"
        "   Description . . . . . . . . . . . : Intel(R) Dual Band Wireless-AC 8265\n"
        "   IPv4 Address. . . . . . . . . . . : 10.20.0.225\n"
        "   Subnet Mask . . . . . . . . . . . : 255.255.252.0\n"
        "   Default Gateway . . . . . . . . . : 10.20.3.254\n"
    )
    parsed = parse_ipconfig(ipconfig_text)
    assert parsed.gateway_ip == LIVE_GATEWAY
    assert parsed.local_ip == LIVE_LOCAL_IP
    assert parsed.prefix_len == 22

    # PowerShell returning ProxyGW is rejected; ipconfig fallback wins.
    tun_payload = json.dumps(
        {
            "gateway": "172.19.0.1",
            "interface_name": "ProxyGW",
            "interface_desc": "sing-box TUN",
            "local_ip": "172.19.0.1",
            "prefix_len": 30,
            "dns": [],
            "gateway_mac": None,
        }
    )

    def runner(argv: object) -> str | None:
        args = list(argv)  # type: ignore[arg-type]
        if args and args[0] == "powershell":
            return tun_payload
        if args[:2] == ["netsh", "wlan"]:
            return NETSH_CONNECTED
        if args[:2] == ["arp", "-a"]:
            return ARP_GATEWAY
        if args and args[0] == "ipconfig":
            return ipconfig_text
        return None

    raw = WindowsSource(runner=runner).read()
    assert raw.gateway_ip == LIVE_GATEWAY
    assert raw.kind == "wifi" and raw.ssid == LIVE_SSID
    net = build_network_id(raw)
    assert net is not None and net.key == LIVE_KEY


def test_windows_source_disconnected_wlan_attaches_no_ssid() -> None:
    import json

    from core.netid import WindowsSource

    payload = json.dumps(
        {
            "gateway": LIVE_GATEWAY,
            "interface_name": "Ethernet",
            "local_ip": "192.168.1.20",
            "prefix_len": 24,
            "dns": ["192.168.1.1"],
            "gateway_mac": "AA-BB-CC-DD-EE-01",
        }
    )

    def runner(argv: object) -> str | None:
        args = list(argv)  # type: ignore[arg-type]
        if args and args[0] == "powershell":
            return payload
        if args[:2] == ["netsh", "wlan"]:
            return NETSH_DISCONNECTED
        return None

    raw = WindowsSource(runner=runner).read()
    assert raw.kind == "ethernet"
    assert raw.ssid is None and raw.bssid is None
    net = build_network_id(raw)
    assert net is not None and net.subnet == "192.168.1.0/24"
