"""Gate G1: contracts are importable and the fakes satisfy them structurally."""

from __future__ import annotations

from core.contracts import (
    ConnSnapshot,
    DomainRecord,
    Engine,
    Method,
    NetworkDetector,
    NetworkId,
    NetworkProfile,
    ProbeResult,
    Prober,
    RuleSetWriter,
    SingBoxController,
    Store,
    Verdict,
)
from tests.fakes import (
    CAMPUS_WIFI,
    FakeDetector,
    FakeEngine,
    FakeProber,
    FakeRuleSetWriter,
    FakeSingBox,
    FakeStore,
)


def test_network_id_is_frozen() -> None:
    import dataclasses

    assert dataclasses.is_dataclass(NetworkId)
    assert NetworkId.__dataclass_params__.frozen
    assert CAMPUS_WIFI.ssid == "Campus-WiFi"


def test_fakes_satisfy_protocols_structurally() -> None:
    for fake, proto in [
        (FakeDetector(), NetworkDetector),
        (FakeStore(), Store),
        (FakeProber(), Prober),
        (FakeRuleSetWriter(), RuleSetWriter),
        (FakeSingBox(), SingBoxController),
        (FakeEngine(), Engine),
    ]:
        for name in proto.__protocol_attrs__ if hasattr(proto, "__protocol_attrs__") else dir(proto):
            if name.startswith("_"):
                continue
            assert hasattr(fake, name), f"{type(fake).__name__} missing {name}"


async def test_fakes_behave() -> None:
    store = FakeStore()
    prof = store.load(CAMPUS_WIFI)
    assert isinstance(prof, NetworkProfile) and prof.domains == {}

    store.record(
        CAMPUS_WIFI.key,
        "steamcommunity.com",
        DomainRecord(blocked=True, confidence=0.98, method="sni-drop"),
    )
    assert store.blocked_hosts(CAMPUS_WIFI.key) == {"steamcommunity.com"}

    prober = FakeProber()
    prober.set("steamcommunity.com", "timeout", "ok", "sni-drop")
    res = await prober.probe("steamcommunity.com")
    assert isinstance(res, ProbeResult) and res.method == "sni-drop"

    sb = FakeSingBox()
    sb.start(CAMPUS_WIFI.key)
    assert sb.running and sb.connections() == []
    assert isinstance(sb.health().vm_reachable, bool)

    engine = FakeEngine()
    engine.force_proxy("store.epicgames.com")
    assert engine.forced == ["store.epicgames.com"]

    conn = ConnSnapshot("id1", "steamcommunity.com", ["vm"], 10, 5, "t", None)
    assert conn.chains == ["vm"]
