"""Offline tests for :mod:`core.prober` using a fake transport (no sockets)."""

from __future__ import annotations

import asyncio
import time

import pytest

from core.contracts import DomainRecord, ProbeResult
from core.prober import ProbeOutcome, Prober, classify
from tests.fakes import CAMPUS_WIFI, FakeStore, now_iso


class FakeTransport:
    """Scripted :class:`core.prober.ProbeTransport` keyed by host."""

    def __init__(
        self,
        direct: dict[str, str] | None = None,
        proxy: dict[str, str] | None = None,
        *,
        direct_ips: dict[str, tuple[str, ...]] | None = None,
        proxy_ips: dict[str, tuple[str, ...]] | None = None,
        delay: float = 0.0,
    ) -> None:
        self.direct = direct or {}
        self.proxy = proxy or {}
        self.direct_ips = direct_ips or {}
        self.proxy_ips = proxy_ips or {}
        self.delay = delay
        self.calls: list[tuple[str, str]] = []
        self.active = 0
        self.max_active = 0

    async def probe_direct(self, host: str) -> ProbeOutcome:
        return await self._run("direct", host, self.direct, self.direct_ips)

    async def probe_proxy(self, host: str) -> ProbeOutcome:
        return await self._run("proxy", host, self.proxy, self.proxy_ips)

    async def _run(
        self,
        side: str,
        host: str,
        mapping: dict[str, str],
        ips: dict[str, tuple[str, ...]],
    ) -> ProbeOutcome:
        self.calls.append((side, host))
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            verdict = mapping.get(host, "timeout")
            rtt = 12 if verdict == "ok" else None
            return ProbeOutcome(verdict, rtt, tuple(ips.get(host, ())))
        finally:
            self.active -= 1


class SlowTransport:
    """A misbehaving transport that ignores its own timeout."""

    def __init__(self, direct_sleep: float = 10.0, proxy_sleep: float = 10.0) -> None:
        self.direct_sleep = direct_sleep
        self.proxy_sleep = proxy_sleep
        self.calls = 0

    async def probe_direct(self, host: str) -> ProbeOutcome:
        self.calls += 1
        await asyncio.sleep(self.direct_sleep)
        return ProbeOutcome("ok", 999)

    async def probe_proxy(self, host: str) -> ProbeOutcome:
        self.calls += 1
        await asyncio.sleep(self.proxy_sleep)
        return ProbeOutcome("ok", 999)


class RaisingTransport:
    async def probe_direct(self, host: str) -> ProbeOutcome:
        raise ConnectionError("boom")

    async def probe_proxy(self, host: str) -> ProbeOutcome:
        return ProbeOutcome("ok", 5)


# ---------------------------------------------------------------------------
# Classification table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("direct_verdict", "proxy_verdict", "expected_method"),
    [
        ("ok", "ok", "clean"),
        ("ok", "timeout", "clean"),
        ("ok", "unreachable", "clean"),
        ("timeout", "ok", "sni-drop"),
        ("tls_error", "ok", "sni-drop"),
        ("reset", "ok", "sni-reset"),
        ("unreachable", "ok", "ip-blackhole"),
        ("dns_bad", "ok", "dns-poisoned"),
        ("timeout", "timeout", "unknown"),
        ("timeout", "unreachable", "unknown"),
        ("timeout", "tls_error", "unknown"),
        ("timeout", "reset", "unknown"),
        ("reset", "reset", "unknown"),
        ("reset", "timeout", "unknown"),
        ("unreachable", "timeout", "unknown"),
        ("dns_bad", "timeout", "unknown"),
        ("tls_error", "tls_error", "unknown"),
        ("unreachable", "unreachable", "unknown"),
    ],
)
async def test_probe_classification_table(
    direct_verdict: str, proxy_verdict: str, expected_method: str
) -> None:
    host = "steamcommunity.com"
    transport = FakeTransport(
        direct={host: direct_verdict}, proxy={host: proxy_verdict}
    )
    prober = Prober(transport=transport)
    result = await prober.probe(host)

    assert isinstance(result, ProbeResult)
    assert result.host == host
    assert result.direct == direct_verdict
    assert result.proxy == proxy_verdict
    assert result.method == expected_method
    assert result.rtt_direct_ms == (12 if direct_verdict == "ok" else None)
    assert result.rtt_proxy_ms == (12 if proxy_verdict == "ok" else None)
    assert set(transport.calls) == {("direct", host), ("proxy", host)}


def test_classify_direct() -> None:
    # Direct checks of the pure helper, including DNS mismatch inputs.
    assert classify("ok", "timeout") == "clean"
    assert classify("timeout", "ok") == "sni-drop"
    assert classify("reset", "ok") == "sni-reset"
    assert classify("unreachable", "ok") == "ip-blackhole"
    assert classify("dns_bad", "ok") == "dns-poisoned"
    assert classify("timeout", "timeout") == "unknown"
    assert (
        classify("timeout", "ok", ["104.16.0.1"], ["203.0.113.5"]) == "dns-poisoned"
    )
    assert (
        classify("timeout", "ok", ["104.16.0.1"], ["104.16.0.1"]) == "sni-drop"
    )
    assert (
        classify("timeout", "ok", ["104.16.0.1", "104.16.0.2"], ["104.16.0.2"])
        == "sni-drop"
    )
    assert classify("timeout", "timeout", ["1.1.1.1"], ["2.2.2.2"]) == "unknown"
    assert classify("reset", "ok", [], ["2.2.2.2"]) == "sni-reset"


async def test_dns_mismatch_from_resolved_ips_marks_dns_poisoned() -> None:
    host = "store.steampowered.com"
    transport = FakeTransport(
        direct={host: "timeout"},
        proxy={host: "ok"},
        direct_ips={host: ("104.16.0.1",)},
        proxy_ips={host: ("203.0.113.5",)},
    )
    result = await Prober(transport=transport).probe(host)
    assert result.method == "dns-poisoned"
    assert result.resolved_direct == ["104.16.0.1"]
    assert result.resolved_proxy == ["203.0.113.5"]


async def test_tunnel_dns_canary_overrides_proxy_answers() -> None:
    host = "store.steampowered.com"
    transport = FakeTransport(
        direct={host: "timeout"},
        proxy={host: "ok"},
        direct_ips={host: ("104.16.0.1",)},
    )
    calls: list[str] = []

    async def poisoned(queried: str) -> list[str]:
        calls.append(queried)
        return ["203.0.113.9"]

    async def honest(queried: str) -> list[str]:
        calls.append(queried)
        return ["104.16.0.1"]

    result = await Prober(
        transport=transport, tunnel_dns_resolver=poisoned
    ).probe(host)
    assert result.method == "dns-poisoned"
    assert result.resolved_proxy == ["203.0.113.9"]
    assert calls == [host]

    result = await Prober(transport=transport, tunnel_dns_resolver=honest).probe(host)
    assert result.method == "sni-drop"
    assert result.resolved_proxy == ["104.16.0.1"]


async def test_failing_tunnel_dns_canary_is_ignored() -> None:
    host = "steamcommunity.com"
    transport = FakeTransport(direct={host: "timeout"}, proxy={host: "ok"})

    async def broken(queried: str) -> list[str]:
        raise OSError("tunnel DNS down")

    result = await Prober(transport=transport, tunnel_dns_resolver=broken).probe(host)
    assert result.method == "sni-drop"
    assert result.resolved_proxy == []


# ---------------------------------------------------------------------------
# Timeouts and transport failures
# ---------------------------------------------------------------------------


async def test_hard_timeout_caps_a_hanging_transport() -> None:
    prober = Prober(transport=SlowTransport(), hard_timeout=0.05)
    started = time.monotonic()
    result = await prober.probe("steamcommunity.com")
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    assert result.direct == "timeout"
    assert result.proxy == "timeout"
    assert result.method == "unknown"


async def test_one_sided_hang_falls_back_to_sni_drop() -> None:
    prober = Prober(
        transport=SlowTransport(direct_sleep=10.0, proxy_sleep=0.0), hard_timeout=0.05
    )
    result = await prober.probe("steamcommunity.com")
    assert result.direct == "timeout"
    assert result.proxy == "ok"
    assert result.method == "sni-drop"


async def test_transport_exception_becomes_verdict_not_crash() -> None:
    result = await Prober(transport=RaisingTransport()).probe("steamcommunity.com")
    assert result.direct == "unreachable"
    assert result.proxy == "ok"
    assert result.method == "ip-blackhole"


async def test_unknown_verdict_from_transport_is_coerced() -> None:
    class WeirdTransport(FakeTransport):
        async def probe_direct(self, host: str) -> ProbeOutcome:
            return ProbeOutcome("banana")  # type: ignore[arg-type]

    result = await Prober(transport=WeirdTransport(proxy={"h.example.com": "ok"})).probe(
        "h.example.com"
    )
    assert result.direct == "unreachable"
    assert result.method == "ip-blackhole"


# ---------------------------------------------------------------------------
# probe_many / concurrency
# ---------------------------------------------------------------------------


async def test_probe_many_preserves_order_and_caps_concurrency() -> None:
    hosts = [f"host{i}.example.com" for i in range(20)]
    transport = FakeTransport(
        direct={f"host{i}.example.com": "timeout" for i in range(20)},
        proxy={f"host{i}.example.com": "ok" for i in range(20)},
        delay=0.02,
    )
    prober = Prober(transport=transport)
    results = await prober.probe_many(hosts)

    assert [r.host for r in results] == hosts
    assert all(r.method == "sni-drop" for r in results)
    # 8 hosts in flight, each running a direct and a proxy call -> <= 16.
    assert 8 < transport.max_active <= 16


async def test_probe_many_honours_custom_concurrency_limit() -> None:
    hosts = [f"h{i}.example.com" for i in range(10)]
    transport = FakeTransport(delay=0.02)
    results = await Prober(transport=transport, max_concurrency=3).probe_many(hosts)
    assert len(results) == 10
    # 3 hosts in flight, 2 calls each.
    assert 3 < transport.max_active <= 6


async def test_probe_many_empty() -> None:
    transport = FakeTransport()
    assert await Prober(transport=transport).probe_many([]) == []
    assert transport.calls == []


# ---------------------------------------------------------------------------
# Deny list / normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST.",
        "localhost.localdomain",
        "foo.localhost",
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "0.0.0.0",
        "10.1.2.3",
        "172.16.0.5",
        "10.20.0.225",  # the laptop itself
        "192.168.1.1",
        "169.254.10.10",
        "203.0.113.10",  # recon VM public IP
        "",
        "   ",
    ],
)
async def test_excluded_hosts_are_never_probed(host: str) -> None:
    transport = FakeTransport()
    result = await Prober(transport=transport, deny_hosts=["203.0.113.10"]).probe(host)
    assert transport.calls == []
    assert result.method == "unknown"


async def test_injected_deny_hosts_are_skipped() -> None:
    transport = FakeTransport()
    prober = Prober(
        transport=transport, deny_hosts=["Tunnel.Example.COM", "203.0.113.10"]
    )
    result = await prober.probe("tunnel.example.com")
    assert transport.calls == []
    assert result.method == "unknown"

    result = await prober.probe("203.0.113.10")
    assert transport.calls == []
    assert result.method == "unknown"
    assert "tunnel.example.com" in prober.deny_hosts


async def test_host_is_normalised_before_probing() -> None:
    transport = FakeTransport(
        direct={"steamcommunity.com": "timeout"},
        proxy={"steamcommunity.com": "ok"},
    )
    result = await Prober(transport=transport).probe("  SteamCommunity.COM. ")
    assert result.host == "steamcommunity.com"
    assert result.method == "sni-drop"
    assert ("direct", "steamcommunity.com") in transport.calls


async def test_public_ip_literal_is_allowed() -> None:
    transport = FakeTransport(direct={"8.8.8.8": "ok"}, proxy={"8.8.8.8": "ok"})
    result = await Prober(transport=transport).probe("8.8.8.8")
    assert result.method == "clean"
    assert len(transport.calls) == 2


# ---------------------------------------------------------------------------
# Record merging / confidence
# ---------------------------------------------------------------------------


def _result(direct: str, proxy: str, method: str, host: str = "h.example.com") -> ProbeResult:
    return ProbeResult(
        host=host,
        direct=direct,
        proxy=proxy,
        rtt_direct_ms=10 if direct == "ok" else None,
        rtt_proxy_ms=20 if proxy == "ok" else None,
        method=method,
        resolved_direct=["104.16.0.1"] if direct != "dns_bad" else [],
        resolved_proxy=["104.16.0.1"] if proxy == "ok" else [],
    )


def test_merge_record_smoothing_and_blocked_confidence() -> None:
    prober = Prober(transport=FakeTransport())

    first = prober.merge_record(
        None, _result("timeout", "ok", "sni-drop")
    )
    assert first.blocked is True
    assert first.method == "sni-drop"
    assert first.direct_fail == 1 and first.direct_ok == 0
    assert first.proxy_ok == 1 and first.proxy_fail == 0
    assert first.confidence == pytest.approx((1 + 1) / (1 + 0 + 2))
    assert first.last_checked

    second = prober.merge_record(first, _result("timeout", "ok", "sni-drop"))
    assert second.blocked is True
    assert second.direct_fail == 2
    assert second.confidence == pytest.approx((2 + 1) / (2 + 0 + 2))

    # Mixed history: 4 direct ok, 1 direct fail -> +1 fail => 2 fails / 5 total
    history = DomainRecord(
        blocked=True,
        confidence=0.5,
        method="sni-drop",
        direct_ok=4,
        direct_fail=1,
        proxy_ok=5,
        last_checked="2026-12-16T00:00:00Z",
    )
    updated = prober.merge_record(history, _result("timeout", "ok", "sni-drop"))
    assert updated.direct_fail == 2 and updated.direct_ok == 4
    assert updated.confidence == pytest.approx(3 / 8)
    assert updated.ttl == history.ttl


def test_merge_record_clean_confidence_and_whitelist_free() -> None:
    prober = Prober(transport=FakeTransport())
    first = prober.merge_record(None, _result("ok", "ok", "clean"))
    assert first.blocked is False
    assert first.direct_ok == 1
    assert first.proxy_ok == 1
    assert first.confidence == pytest.approx(2 / 3)

    second = prober.merge_record(first, _result("ok", "ok", "clean"))
    assert second.direct_ok == 2
    assert second.confidence == pytest.approx((2 + 1) / (2 + 0 + 2))

    # Service recovers: previously blocked host now measures clean.
    blocked = DomainRecord(
        blocked=True,
        confidence=0.9,
        method="sni-drop",
        direct_ok=0,
        direct_fail=9,
        proxy_ok=9,
        last_checked="2026-12-16T00:00:00Z",
    )
    recovered = prober.merge_record(blocked, _result("ok", "ok", "clean"))
    assert recovered.blocked is False
    assert recovered.method == "clean"
    assert recovered.direct_ok == 1 and recovered.direct_fail == 9
    assert recovered.confidence == pytest.approx((1 + 1) / (10 + 2))


def test_merge_record_keeps_previous_decision_on_unknown() -> None:
    prober = Prober(transport=FakeTransport())
    blocked = DomainRecord(
        blocked=True,
        confidence=0.8,
        method="sni-drop",
        direct_ok=0,
        direct_fail=4,
        proxy_ok=4,
        last_checked="2026-12-16T00:00:00Z",
    )
    kept = prober.merge_record(blocked, _result("timeout", "timeout", "unknown"))
    assert kept.blocked is True
    assert kept.method == "unknown"
    assert kept.direct_fail == 5 and kept.proxy_fail == 1
    assert kept.confidence == pytest.approx((5 + 1) / (5 + 0 + 2))

    clean = DomainRecord(blocked=False, confidence=0.7, method="clean", direct_ok=3)
    still_clean = prober.merge_record(clean, _result("timeout", "unreachable", "unknown"))
    assert still_clean.blocked is False
    assert still_clean.method == "unknown"

    fresh = prober.merge_record(None, _result("timeout", "timeout", "unknown"))
    assert fresh.blocked is False
    assert fresh.confidence == pytest.approx((0 + 1) / (1 + 0 + 2))


def test_merge_record_rejects_unknown_method() -> None:
    prober = Prober(transport=FakeTransport())
    with pytest.raises(ValueError):
        prober.merge_record(None, _result("timeout", "ok", "not-a-method"))


# ---------------------------------------------------------------------------
# sweep_stale
# ---------------------------------------------------------------------------


def _seeded_store() -> FakeStore:
    store = FakeStore()
    profile = store.load(CAMPUS_WIFI)
    old = "2020-01-01T00:00:00Z"
    fresh = "2999-01-01T00:00:00Z"  # deterministic "checked in the future"
    profile.domains = {
        "stale-blocked.example.com": DomainRecord(
            blocked=True, confidence=0.7, method="sni-drop",
            direct_fail=2, proxy_ok=2, last_checked=old,
        ),
        "stale-clean.example.com": DomainRecord(
            blocked=True, confidence=0.7, method="sni-drop",
            direct_fail=2, proxy_ok=2, last_checked=old,
        ),
        "fresh.example.com": DomainRecord(
            blocked=True, confidence=0.9, method="sni-drop",
            direct_fail=5, proxy_ok=5, last_checked=fresh,
        ),
        "whitelisted.example.com": DomainRecord(
            blocked=True, confidence=0.9, method="sni-drop",
            direct_fail=5, proxy_ok=5, last_checked=old,
        ),
        "allowed.example.com": DomainRecord(
            blocked=False, confidence=0.9, method="clean",
            direct_ok=5, last_checked=old,
        ),
        "10.0.0.5": DomainRecord(
            blocked=True, confidence=0.9, method="sni-drop",
            direct_fail=5, proxy_ok=5, last_checked=old,
        ),
    }
    profile.whitelist = {"whitelisted.example.com"}
    return store


async def test_sweep_stale_reprobes_only_stale_blocked_hosts() -> None:
    store = _seeded_store()
    transport = FakeTransport(
        direct={
            "stale-blocked.example.com": "timeout",
            "stale-clean.example.com": "ok",
        },
        proxy={
            "stale-blocked.example.com": "ok",
            "stale-clean.example.com": "ok",
        },
    )
    prober = Prober(store=store, transport=transport)
    results = await prober.sweep_stale(CAMPUS_WIFI.key, older_than_s=3600)

    probed = {host for _, host in transport.calls}
    assert probed == {"stale-blocked.example.com", "stale-clean.example.com"}
    assert {r.host for r in results} == probed

    profile = store.profiles[CAMPUS_WIFI.key]
    blocked_rec = profile.domains["stale-blocked.example.com"]
    assert blocked_rec.blocked is True
    assert blocked_rec.method == "sni-drop"
    assert blocked_rec.direct_fail == 3 and blocked_rec.proxy_ok == 3
    assert blocked_rec.confidence == pytest.approx((3 + 1) / (3 + 0 + 2))
    assert blocked_rec.last_checked != "2020-01-01T00:00:00Z"

    clean_rec = profile.domains["stale-clean.example.com"]
    assert clean_rec.blocked is False
    assert clean_rec.method == "clean"
    assert clean_rec.direct_ok == 1 and clean_rec.direct_fail == 2
    assert clean_rec.confidence == pytest.approx((1 + 1) / (1 + 2 + 2))

    # Untouched entries remain exactly as seeded.
    assert profile.domains["fresh.example.com"].last_checked == "2999-01-01T00:00:00Z"
    assert profile.domains["fresh.example.com"].direct_fail == 5
    assert profile.domains["whitelisted.example.com"].direct_fail == 5
    assert profile.domains["allowed.example.com"].direct_ok == 5
    assert profile.domains["10.0.0.5"].direct_fail == 5
    assert "fresh.example.com" not in probed
    assert "whitelisted.example.com" not in probed
    assert "10.0.0.5" not in probed


async def test_sweep_stale_without_store_or_known_key_is_noop() -> None:
    transport = FakeTransport()
    assert await Prober(transport=transport).sweep_stale("anything", 60) == []
    store = _seeded_store()
    assert await Prober(store=store, transport=transport).sweep_stale("nosuchkey", 0) == []
    assert transport.calls == []


async def test_sweep_stale_tolerates_unparseable_timestamp() -> None:
    store = FakeStore()
    profile = store.load(CAMPUS_WIFI)
    profile.domains["odd.example.com"] = DomainRecord(
        blocked=True, confidence=0.5, method="sni-drop", last_checked="yesterday"
    )
    transport = FakeTransport(
        direct={"odd.example.com": "timeout"}, proxy={"odd.example.com": "ok"}
    )
    results = await Prober(store=store, transport=transport).sweep_stale(CAMPUS_WIFI.key, 3600)
    assert [r.host for r in results] == ["odd.example.com"]
    assert store.profiles[CAMPUS_WIFI.key].domains["odd.example.com"].direct_fail == 1

async def test_close_writer_aborts_when_wait_closed_hangs(monkeypatch) -> None:
    """A blackholed TLS peer makes wait_closed hang; close must still bound it."""

    from core import prober as prober_mod

    class HangingTransport:
        aborted = False

        def abort(self) -> None:
            self.aborted = True

    class HangingWriter:
        def __init__(self) -> None:
            self.closed = False
            self.transport = HangingTransport()

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            await asyncio.sleep(999)

    monkeypatch.setattr(prober_mod, "CLOSE_TIMEOUT_S", 0.05)
    writer = HangingWriter()
    started = time.monotonic()

    await prober_mod._close_writer(writer)  # type: ignore[arg-type]

    assert writer.closed is True
    assert writer.transport.aborted is True
    assert time.monotonic() - started < 1.0


async def test_close_writer_tolerates_errors_and_none() -> None:
    from core import prober as prober_mod

    class BrokenWriter:
        closed = False

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            raise OSError("already gone")

    await prober_mod._close_writer(None)
    writer = BrokenWriter()
    await prober_mod._close_writer(writer)  # type: ignore[arg-type]
    assert writer.closed is True
