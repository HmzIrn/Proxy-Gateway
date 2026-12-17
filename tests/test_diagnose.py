"""Unit tests for tools/diagnose.py — pure logic only, no real network."""

from __future__ import annotations

import json

import pytest

from tools.diagnose import (
    CLEAN,
    CONTROL_HOSTS,
    DEFAULT_HOSTS,
    DNS_BAD,
    DNS_FAILED,
    DNS_POISONED,
    IP_BLOCKED,
    OK,
    RESET,
    SNI_BLOCKED,
    TIMEOUT,
    TLS_ERROR,
    UNKNOWN,
    CONNECT_FAILED,
    DnsAnswer,
    HostReport,
    ProbeReport,
    Transport,
    classify,
    main,
    parse_hosts,
    parse_proxy,
    render_json,
    render_markdown,
    run,
    to_payload,
)

GOOD_IPS = ("93.184.216.34", "93.184.216.35")
OTHER_IPS = ("198.51.100.28", "198.51.100.17")  # a different public CDN edge


def dns_ok(*ips: str) -> DnsAnswer:
    return DnsAnswer(ips=ips or GOOD_IPS, source="test")


def dns_err(message: str = "gaierror -2: Name or service not known") -> DnsAnswer:
    return DnsAnswer(error=message, source="test")


def direct_ok(ms: int = 43, issuer: str = "DigiCert Inc") -> ProbeReport:
    return ProbeReport(
        OK,
        ms=ms,
        detail="TLS+HTTP ok",
        phase="done",
        ip=GOOD_IPS[0],
        status_line="HTTP/1.1 200 OK",
        cert_issuer=issuer,
    )


def direct_hang(ms: int = 2501, phase: str = "handshake") -> ProbeReport:
    return ProbeReport(
        TIMEOUT,
        ms=ms,
        detail=f"TLS handshake timed out after 2.5s via direct {GOOD_IPS[0]}",
        phase=phase,
        ip=GOOD_IPS[0],
    )


def proxy_ok(ms: int = 220) -> ProbeReport:
    return ProbeReport(
        OK, ms=ms, detail="TLS+HTTP ok via socks5", phase="done",
        status_line="HTTP/1.1 200 OK", cert_issuer="Let's Encrypt",
    )


def proxy_hang(ms: int = 2501) -> ProbeReport:
    return ProbeReport(TIMEOUT, ms=ms, detail="timeout via socks5", phase="handshake")


# --------------------------------------------------------------------------- #
# classify()
# --------------------------------------------------------------------------- #


def test_clean_when_direct_ok() -> None:
    report = classify("example.com", dns_ok(), dns_ok(), direct_ok())
    assert report.verdict == CLEAN
    assert "direct ok in 43 ms" in report.detail
    assert "HTTP/1.1 200 OK" in report.detail
    assert "DigiCert" in report.detail
    assert report.proxy is None
    assert report.dns_state == "match"


def test_clean_wins_even_if_proxy_failed() -> None:
    report = classify("example.com", dns_ok(), dns_ok(), direct_ok(), proxy_hang())
    assert report.verdict == CLEAN
    assert "proxy timeout" in report.detail


def test_sni_blocked_without_proxy_is_labelled_but_honest() -> None:
    report = classify("steamcommunity.com", dns_ok(), dns_ok(), direct_hang())
    assert report.verdict == SNI_BLOCKED
    assert "proxy not tested" in report.detail
    assert "hang at handshake" in report.detail
    assert "DNS normal" in report.detail
    assert report.proxy is None


def test_sni_blocked_with_proxy_ok() -> None:
    report = classify(
        "store.epicgames.com", dns_ok(), dns_ok(), direct_hang(), proxy_ok()
    )
    assert report.verdict == SNI_BLOCKED
    assert "proxy ok in 220 ms" in report.detail
    assert "not tested" not in report.detail


def test_sni_blocked_on_read_timeout() -> None:
    report = classify(
        "store.steampowered.com", dns_ok(), dns_ok(), direct_hang(phase="read")
    )
    assert report.verdict == SNI_BLOCKED
    assert "first-byte read" in report.detail


def test_sni_blocked_on_tls_error_and_reset() -> None:
    tls_err = ProbeReport(
        TLS_ERROR, ms=120, detail="TLS handshake failed: WRONG_VERSION_NUMBER",
        phase="handshake", ip=GOOD_IPS[0],
    )
    assert classify("a.example", dns_ok(), dns_ok(), tls_err).verdict == SNI_BLOCKED

    reset = ProbeReport(
        RESET, ms=15, detail="connection reset", phase="handshake", ip=GOOD_IPS[0]
    )
    report = classify("b.example", dns_ok(), dns_ok(), reset)
    assert report.verdict == SNI_BLOCKED
    assert "sni-reset" in report.detail


def test_ip_blocked_when_tcp_connect_times_out() -> None:
    connect_hang = ProbeReport(
        TIMEOUT, ms=2501, detail="TCP connect to 1.2.3.4:443 timed out",
        phase="connect", ip=GOOD_IPS[0],
    )
    report = classify("steamcommunity.com", dns_ok(), dns_ok(), connect_hang)
    assert report.verdict == IP_BLOCKED
    assert "TCP connect timeout" in report.detail


def test_ip_blocked_when_tcp_connect_refused() -> None:
    refused = ProbeReport(
        CONNECT_FAILED, ms=8, detail="TCP connect failed: connection refused",
        phase="connect", ip=GOOD_IPS[0],
    )
    assert classify("x.example", dns_ok(), dns_ok(), refused).verdict == IP_BLOCKED


def test_dns_poisoned_when_system_nxdomain_but_doh_has_a() -> None:
    report = classify(
        "store.steampowered.com",
        DnsAnswer(error="gaierror -2: Name or service not known"),
        dns_ok("23.45.67.89"),
        ProbeReport(DNS_BAD, detail="no address", phase="dns"),
    )
    assert report.verdict == DNS_POISONED
    assert "23.45.67.89" in report.detail
    assert report.dns_state == "poisoned"


def test_dns_poisoned_on_sinkhole_answer() -> None:
    report = classify(
        "github.com",
        DnsAnswer(ips=("0.0.0.0",)),
        dns_ok(*GOOD_IPS),
        ProbeReport(CONNECT_FAILED, ms=1, detail="connect failed", phase="connect"),
    )
    assert report.verdict == DNS_POISONED
    assert "0.0.0.0" in report.detail
    assert report.dns_state == "poisoned"


def test_disjoint_public_sets_are_cdn_drift_not_poisoning() -> None:
    # api.steampowered.com on Campus-WiFi: the campus resolver returns a nearer
    # Akamai edge than Google DoH. Both are public and legitimate, so the
    # divergence is reported without forcing DNS_POISONED.
    report = classify(
        "api.steampowered.com", dns_ok(*OTHER_IPS), dns_ok(*GOOD_IPS), direct_hang()
    )
    assert report.verdict == SNI_BLOCKED
    assert report.dns_state == "differ"
    assert "CDN edge, not poisoning" in report.detail
    assert "198.51.100.28" in report.detail and "93.184.216.34" in report.detail


def test_dns_not_poisoned_when_sets_overlap() -> None:
    report = classify(
        "github.com",
        DnsAnswer(ips=("93.184.216.34", "1.1.1.1")),
        DnsAnswer(ips=("93.184.216.34", "1.1.1.1", "2.2.2.2")),
        direct_ok(),
    )
    assert report.verdict == CLEAN
    assert report.dns_state == "match"


def test_no_doh_answer_is_unverified_not_poisoned() -> None:
    report = classify(
        "example.com", dns_ok(), dns_err("TimeoutError: timed out"), direct_hang()
    )
    assert report.verdict == SNI_BLOCKED
    assert report.dns_state == "unverified"


def test_both_paths_fail_is_unknown() -> None:
    report = classify(
        "steamcommunity.com", dns_ok(), dns_ok(), direct_hang(), proxy_hang()
    )
    assert report.verdict == UNKNOWN
    assert "both paths failed" in report.detail


def test_dns_failed_when_both_resolvers_empty() -> None:
    report = classify(
        "nothing.example",
        dns_err(),
        DnsAnswer(error="NXDOMAIN", source="doh"),
        ProbeReport(DNS_BAD, detail="no address", phase="dns"),
    )
    assert report.verdict == DNS_FAILED
    assert report.dns_state == "failed"
    assert "gaierror" in report.detail


def test_unknown_for_unexpected_probe_shape() -> None:
    weird = ProbeReport("something_else", ms=5, detail="?", phase="proxy")
    assert classify("h.example", dns_ok(), dns_ok(), weird).verdict == UNKNOWN


# --------------------------------------------------------------------------- #
# run() with an injected transport
# --------------------------------------------------------------------------- #


def make_transport(calls: list[str] | None = None) -> Transport:
    def resolve_system(host: str) -> DnsAnswer:
        if calls is not None:
            calls.append(f"system:{host}")
        return dns_ok()

    def resolve_doh(host: str) -> DnsAnswer:
        if calls is not None:
            calls.append(f"doh:{host}")
        return dns_ok()

    def probe_direct(host: str, ips: tuple[str, ...]) -> ProbeReport:
        if calls is not None:
            calls.append(f"direct:{host}")
        return direct_ok() if host in CONTROL_HOSTS else direct_hang()

    def probe_proxy(host: str, proxy: str, ips: tuple[str, ...]) -> ProbeReport:
        if calls is not None:
            calls.append(f"proxy:{host}:{proxy}")
        return proxy_ok()

    return Transport(resolve_system, resolve_doh, probe_direct, probe_proxy)


def test_run_preserves_order_and_skips_proxy_when_unset() -> None:
    calls: list[str] = []
    hosts = ["b.example", "a.example", "c.example"]
    reports = run(hosts, make_transport(calls), proxy=None)
    assert [r.host for r in reports] == hosts
    assert all(not call.startswith("proxy:") for call in calls)
    assert all(r.verdict == SNI_BLOCKED for r in reports)


def test_run_with_proxy_marks_sni_blocked() -> None:
    reports = run(
        ["steamcommunity.com"], make_transport(), proxy="socks5h://127.0.0.1:1081"
    )
    assert reports[0].verdict == SNI_BLOCKED
    assert reports[0].proxy is not None and reports[0].proxy.ok


def test_run_empty_hosts() -> None:
    assert run([], make_transport()) == []


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

NETWORK = {
    "ssid": "Campus-WiFi",
    "bssid": "02:aa:bb:cc:dd:ae",
    "ipv4": "10.20.0.225",
    "subnet": "10.20.0.0/22",
    "gateway": "10.20.3.254",
    "gateway_mac": "02:aa:bb:cc:dd:01",
    "dns": ["10.20.0.53", "8.8.8.8"],
    "notes": [],
}


def sample_reports() -> list[HostReport]:
    return [
        classify("example.com", dns_ok(), dns_ok(), direct_ok()),
        classify("steamcommunity.com", dns_ok(), dns_ok(), direct_hang()),
        classify(
            "store.epicgames.com",
            DnsAnswer(error="gaierror -2: Name or service not known"),
            dns_ok(*GOOD_IPS),
            ProbeReport(DNS_BAD, detail="no address", phase="dns"),
        ),
    ]


def test_markdown_table_shape() -> None:
    text = render_markdown(
        sample_reports(),
        network=NETWORK,
        proxy=None,
        timeout=2.5,
        generated="2026-12-17 00:00:00Z",
    )
    assert "| Host | System DNS | DoH | Direct | Proxy | Verdict | Detail |" in text
    assert "| SSID | Campus-WiFi |" in text
    assert "| Subnet | 10.20.0.0/22 |" in text
    assert "| Gateway MAC | 02:aa:bb:cc:dd:01 |" in text
    assert "| DNS | 10.20.0.53, 8.8.8.8 |" in text
    for host in ("example.com", "steamcommunity.com", "store.epicgames.com"):
        assert host in text
    assert CLEAN in text and SNI_BLOCKED in text and DNS_POISONED in text
    # No proxy was used, so every proxy cell must say so.
    assert text.count("not-tested") == len(sample_reports())
    assert "**CLEAN** 1" in text
    assert "**SNI_BLOCKED** 1" in text
    assert "**DNS_POISONED** 1" in text


def test_markdown_without_network_facts() -> None:
    text = render_markdown(sample_reports(), generated="t")
    assert "## Local network" not in text
    assert "## Probes" in text


def test_markdown_reports_clean_dns_summary() -> None:
    reports = [classify("example.com", dns_ok(), dns_ok(), direct_ok())]
    text = render_markdown(reports, generated="t")
    assert "DNS: clean" in text


def test_markdown_reports_dns_poisoned_summary() -> None:
    text = render_markdown(sample_reports(), generated="t")
    assert "DNS: POISONED on store.epicgames.com" in text


def test_markdown_reports_cdn_drift_summary() -> None:
    reports = [
        classify(
            "api.steampowered.com", dns_ok(*OTHER_IPS), dns_ok(*GOOD_IPS), direct_hang()
        )
    ]
    text = render_markdown(reports, generated="t")
    assert "DNS: not poisoned; CDN edge differs from DoH on api.steampowered.com" in text


def test_markdown_escapes_pipes_in_details() -> None:
    reports = [classify("example.com", dns_ok(), dns_ok(), direct_ok())]
    text = render_markdown(reports, generated="t")
    row = next(line for line in text.splitlines() if line.startswith("| example.com |"))
    assert row.count(" | ") == 6  # 7 columns -> 6 separators, pipes in detail escaped


def test_json_payload_round_trips() -> None:
    text = render_json(
        sample_reports(),
        network=NETWORK,
        proxy="socks5h://127.0.0.1:1081",
        timeout=2.5,
        generated="2026-12-17T00:00:00Z",
    )
    payload = json.loads(text)
    assert payload["generated"] == "2026-12-17T00:00:00Z"
    assert payload["timeout_s"] == 2.5
    assert payload["proxy"] == "socks5h://127.0.0.1:1081"
    assert payload["network"]["ssid"] == "Campus-WiFi"
    assert payload["summary"] == {CLEAN: 1, SNI_BLOCKED: 1, DNS_POISONED: 1}

    by_host = {entry["host"]: entry for entry in payload["hosts"]}
    assert by_host["example.com"]["verdict"] == CLEAN
    assert by_host["example.com"]["direct"]["status_line"] == "HTTP/1.1 200 OK"
    assert by_host["example.com"]["direct"]["cert_issuer"] == "DigiCert Inc"
    assert by_host["steamcommunity.com"]["direct"]["ms"] == 2501
    assert by_host["steamcommunity.com"]["direct"]["phase"] == "handshake"
    assert by_host["steamcommunity.com"]["proxy"] is None
    assert by_host["store.epicgames.com"]["dns_state"] == "poisoned"
    assert by_host["store.epicgames.com"]["system_dns"]["ips"] == []


def test_payload_is_json_serialisable_without_network() -> None:
    payload = to_payload([classify("x.example", dns_ok(), dns_ok(), direct_hang())])
    assert json.loads(json.dumps(payload))["summary"] == {SNI_BLOCKED: 1}


# --------------------------------------------------------------------------- #
# CLI plumbing (fake transport, fake facts)
# --------------------------------------------------------------------------- #


def test_main_json_with_fake_transport(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["--hosts", "example.com,steamcommunity.com", "--json"],
        transport=make_transport(),
        facts=NETWORK,
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["network"]["ssid"] == "Campus-WiFi"
    assert [entry["host"] for entry in payload["hosts"]] == [
        "example.com",
        "steamcommunity.com",
    ]
    assert payload["summary"] == {CLEAN: 1, SNI_BLOCKED: 1}


def test_main_table_with_fake_transport(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["--hosts", "steamcommunity.com"],
        transport=make_transport(),
        facts=NETWORK,
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "## Local network" in out
    assert "| steamcommunity.com |" in out
    assert SNI_BLOCKED in out


def test_main_default_hosts(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--json"], transport=make_transport(), facts=NETWORK)
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert [entry["host"] for entry in payload["hosts"]] == list(DEFAULT_HOSTS)
    assert len(DEFAULT_HOSTS) == 8


def test_main_rejects_bad_timeout() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--timeout", "0"], transport=make_transport(), facts=NETWORK)
    assert excinfo.value.code == 2


def test_main_rejects_http_proxy() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--proxy", "http://127.0.0.1:8080"], transport=make_transport(), facts=NETWORK)
    assert excinfo.value.code == 2


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("socks5h://127.0.0.1:1081", ("127.0.0.1", 1081)),
        ("socks5://proxy.local", ("proxy.local", 1080)),
        ("127.0.0.1:1081", ("127.0.0.1", 1081)),
        ("http://127.0.0.1:8080", None),
        ("socks5h://user:pass@127.0.0.1:1081", None),
    ],
)
def test_parse_proxy(value: str, expected: tuple[str, int] | None) -> None:
    assert parse_proxy(value) == expected


def test_parse_hosts_dedupes_and_lowercases() -> None:
    assert parse_hosts(["A.com,b.com", " a.com ", "", "C.com"]) == [
        "a.com",
        "b.com",
        "c.com",
    ]
    assert parse_hosts(None) == []


def test_default_hosts_seed_list() -> None:
    assert CONTROL_HOSTS == ("example.com", "github.com", "cloudflare.com")
    assert set(DEFAULT_HOSTS) - set(CONTROL_HOSTS) == {
        "steamcommunity.com",
        "store.steampowered.com",
        "api.steampowered.com",
        "store.epicgames.com",
        "launcher.epicgames.com",
    }
