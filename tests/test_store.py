"""Offline tests for :mod:`core.store` (files live under a throwaway workdir)."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.contracts import DomainRecord, NetworkId, NetworkProfile
from core.store import (
    SCHEMA_VERSION,
    Store,
    domain_from_dict,
    domain_to_dict,
    network_from_dict,
    network_to_dict,
    profile_from_dict,
    profile_to_dict,
)
from tests.fakes import CAMPUS_WIFI, FakeClock


@pytest.fixture
def workdir() -> Iterator[Path]:
    """Throwaway directory under the OS temp root (never real LOCALAPPDATA).

    The pytest ``tmp_path`` fixture is unusable on this host because the stale
    ``%TEMP%\\pytest-of-<user>`` directory denies all access.
    """

    path = Path(tempfile.mkdtemp(prefix="proxygw-store-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def make_net(key: str = "aaaaaaaaaaaa", **overrides: object) -> NetworkId:
    fields: dict[str, object] = {
        "key": key,
        "kind": "wifi",
        "ssid": "Campus-WiFi",
        "bssid": "02:aa:bb:cc:dd:eb",
        "gateway_mac": "02:aa:bb:cc:dd:01",
        "subnet": "10.20.0.0/22",
        "dns": ("10.20.0.53", "8.8.8.8"),
    }
    fields.update(overrides)
    return NetworkId(**fields)  # type: ignore[arg-type]


def sample_record(**overrides: object) -> DomainRecord:
    fields: dict[str, object] = {
        "blocked": True,
        "confidence": 0.75,
        "method": "sni-drop",
        "direct_ok": 0,
        "direct_fail": 3,
        "proxy_ok": 3,
        "proxy_fail": 0,
        "resolved_direct": ["104.16.0.1"],
        "resolved_proxy": ["104.16.0.1"],
        "last_checked": "2026-12-17T00:00:30Z",
        "ttl": 3600,
    }
    fields.update(overrides)
    return DomainRecord(**fields)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# load / create / round-trip
# ---------------------------------------------------------------------------


def test_load_creates_blank_profile_on_disk(workdir: Path) -> None:
    clock = FakeClock("2026-12-17T00:00:00Z")
    store = Store(workdir, clock=clock.now)
    profile = store.load(CAMPUS_WIFI)

    assert isinstance(profile, NetworkProfile)
    assert profile.schema == SCHEMA_VERSION == 1
    assert profile.network == CAMPUS_WIFI
    assert profile.label == "Campus-WiFi"
    assert profile.first_seen == profile.last_seen == "2026-12-17T00:00:00Z"
    assert profile.domains == {}
    assert profile.whitelist == set()
    assert profile.ip_blackhole == []

    path = workdir / "networks" / f"{CAMPUS_WIFI.key}.json"
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    assert data["network"] == {
        "key": CAMPUS_WIFI.key,
        "kind": "wifi",
        "ssid": "Campus-WiFi",
        "bssid": "02:aa:bb:cc:dd:ae",
        "gateway_mac": "02:aa:bb:cc:dd:01",
        "subnet": "10.20.0.0/22",
        "dns": ["10.20.0.53", "8.8.8.8"],
    }


def test_load_is_idempotent_and_does_not_rewrite(workdir: Path) -> None:
    store = Store(workdir, clock=FakeClock("2026-12-17T00:00:00Z").now)
    store.load(CAMPUS_WIFI)
    path = workdir / "networks" / f"{CAMPUS_WIFI.key}.json"
    before = path.read_bytes()

    again = Store(workdir, clock=FakeClock("2026-12-18T00:00:00Z").now).load(CAMPUS_WIFI)
    assert again.first_seen == "2026-12-17T00:00:00Z"
    assert path.read_bytes() == before


def test_full_profile_and_domain_record_round_trip(workdir: Path) -> None:
    clock = FakeClock("2026-12-17T01:02:03Z")
    store = Store(workdir, clock=clock.now)
    profile = store.load(make_net())
    profile.domains["steamcommunity.com"] = DomainRecord(
        blocked=True,
        confidence=0.98,
        method="sni-drop",
        direct_ok=1,
        direct_fail=9,
        proxy_ok=8,
        proxy_fail=2,
        resolved_direct=["104.16.0.1", "104.16.0.2"],
        resolved_proxy=["104.16.0.1"],
        last_checked="2026-12-17T01:02:03Z",
        ttl=1800,
    )
    profile.domains["example.com"] = DomainRecord(
        blocked=False, confidence=0.5, method="clean", direct_ok=1
    )
    profile.whitelist = {"pypi.org"}
    profile.ip_blackhole = ["203.0.113.9"]
    profile.label = "Campus-WiFi"
    store.save(profile)

    reloaded = Store(workdir).load(make_net())
    assert reloaded.schema == 1
    assert reloaded.network == profile.network
    assert reloaded.label == profile.label
    assert reloaded.first_seen == profile.first_seen
    assert reloaded.last_seen == profile.last_seen
    assert reloaded.domains == profile.domains
    assert reloaded.whitelist == {"pypi.org"}
    assert reloaded.ip_blackhole == ["203.0.113.9"]
    assert isinstance(reloaded.domains["steamcommunity.com"], DomainRecord)
    assert reloaded.domains["steamcommunity.com"].resolved_direct == [
        "104.16.0.1",
        "104.16.0.2",
    ]
    # tuple/set containers survive JSON (lists on disk become tuples/sets).
    assert reloaded.network.dns == ("10.20.0.53", "8.8.8.8")
    assert isinstance(reloaded.whitelist, set)


def test_serializers_round_trip_directly() -> None:
    rec = sample_record()
    assert domain_from_dict(domain_to_dict(rec)) == rec
    net = make_net()
    assert network_from_dict(network_to_dict(net)) == net


# ---------------------------------------------------------------------------
# record / whitelist / forget
# ---------------------------------------------------------------------------


def test_record_updates_domains_and_last_seen(workdir: Path) -> None:
    clock = FakeClock("2026-12-17T00:00:00Z")
    store = Store(workdir, clock=clock.now)
    net = make_net()
    store.load(net)
    assert store.load(net).last_seen == "2026-12-17T00:00:00Z"

    clock.advance(30)
    rec = sample_record(last_checked="2026-12-17T00:00:30Z")
    store.record(net.key, "steamcommunity.com", rec)

    on_disk = Store(workdir).load(net)
    assert on_disk.domains == {"steamcommunity.com": rec}
    assert on_disk.last_seen == "2026-12-17T00:00:30Z"


def test_blocked_hosts_respects_whitelist(workdir: Path) -> None:
    store = Store(workdir)
    net = make_net()
    store.load(net)
    store.record(net.key, "steamcommunity.com", sample_record())
    store.record(net.key, "store.epicgames.com", sample_record(method="sni-reset"))
    store.record(
        net.key, "example.com", sample_record(blocked=False, method="clean")
    )
    assert store.blocked_hosts(net.key) == {
        "steamcommunity.com",
        "store.epicgames.com",
    }

    store.add_whitelist(net.key, "store.epicgames.com")
    assert store.whitelist(net.key) == {"store.epicgames.com"}
    assert store.blocked_hosts(net.key) == {"steamcommunity.com"}

    # whitelist is persisted
    fresh = Store(workdir)
    assert fresh.whitelist(net.key) == {"store.epicgames.com"}
    assert fresh.blocked_hosts(net.key) == {"steamcommunity.com"}

    fresh.remove_whitelist(net.key, "store.epicgames.com")
    assert fresh.whitelist(net.key) == set()
    assert fresh.blocked_hosts(net.key) == {
        "steamcommunity.com",
        "store.epicgames.com",
    }


def test_forget_removes_host_and_persists(workdir: Path) -> None:
    store = Store(workdir)
    net = make_net()
    store.load(net)
    store.record(net.key, "steamcommunity.com", sample_record())
    store.record(net.key, "api.steampowered.com", sample_record())

    store.forget(net.key, "steamcommunity.com")
    store.forget(net.key, "not-there.example.com")  # no-op

    fresh = Store(workdir).load(net)
    assert set(fresh.domains) == {"api.steampowered.com"}

    with pytest.raises(KeyError):
        Store(workdir).forget("ffffffffffff", "x.example.com")


def test_record_unknown_key_raises_keyerror(workdir: Path) -> None:
    store = Store(workdir)
    with pytest.raises(KeyError):
        store.record("ffffffffffff", "example.com", sample_record())


# ---------------------------------------------------------------------------
# Isolation (R3)
# ---------------------------------------------------------------------------


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_mutating_one_profile_leaves_the_other_bytes_untouched(workdir: Path) -> None:
    store = Store(workdir)
    net_a = make_net("aaaaaaaaaaaa", ssid="Campus-WiFi")
    net_b = make_net(
        "bbbbbbbbbbbb",
        ssid="HomeWiFi",
        bssid="aa:bb:cc:dd:ee:ff",
        gateway_mac="11:22:33:44:55:66",
        subnet="192.168.1.0/24",
        dns=("192.168.1.1",),
    )
    store.load(net_a)
    store.load(net_b)
    path_a = workdir / "networks" / f"{net_a.key}.json"
    path_b = workdir / "networks" / f"{net_b.key}.json"
    digest_a_before = _sha(path_a)

    for i in range(25):
        store.record(net_b.key, f"blocked-{i}.example.com", sample_record(blocked=bool(i)))
    store.add_whitelist(net_b.key, "pypi.org")
    store.remove_whitelist(net_b.key, "pypi.org")
    store.forget(net_b.key, "blocked-1.example.com")
    profile_b = store.load(net_b)
    profile_b.label = "Home (renamed)"
    store.save(profile_b)

    assert _sha(path_a) == digest_a_before
    reloaded_a = Store(workdir).load(net_a)
    assert reloaded_a.domains == {}
    assert reloaded_a.whitelist == set()
    assert reloaded_a.label == "Campus-WiFi"

    reloaded_b = Store(workdir).load(net_b)
    assert "blocked-0.example.com" in reloaded_b.domains
    assert "blocked-1.example.com" not in reloaded_b.domains
    assert reloaded_b.label == "Home (renamed)"


def test_save_only_writes_its_own_key(workdir: Path) -> None:
    store = Store(workdir)
    net_a = make_net("aaaaaaaaaaaa")
    net_b = make_net("bbbbbbbbbbbb", ssid="Other")
    store.load(net_a)
    store.load(net_b)
    path_a = workdir / "networks" / f"{net_a.key}.json"
    before = _sha(path_a)
    store.record(net_b.key, "example.org", sample_record())
    assert _sha(path_a) == before
    assert sorted(p.name for p in (workdir / "networks").glob("*.json")) == [
        "aaaaaaaaaaaa.json",
        "bbbbbbbbbbbb.json",
    ]


# ---------------------------------------------------------------------------
# Corrupt quarantine
# ---------------------------------------------------------------------------


def test_corrupt_profile_is_quarantined_and_replaced_with_blank(
    workdir: Path,
) -> None:
    net = make_net()
    networks = workdir / "networks"
    networks.mkdir(parents=True)
    path = networks / f"{net.key}.json"
    path.write_text("{ this is not json", encoding="utf-8")

    store = Store(workdir)
    profile = store.load(net)

    assert profile.domains == {}
    assert profile.whitelist == set()
    assert profile.network == net
    assert path.exists()  # a fresh blank profile now exists
    assert json.loads(path.read_text(encoding="utf-8"))["schema"] == 1

    quarantined = list((networks / "corrupt").glob(f"{net.key}-*.json"))
    assert len(quarantined) == 1
    assert quarantined[0].read_text(encoding="utf-8") == "{ this is not json"

    # Subsequent loads are healthy and do not touch the quarantined copy again.
    again = Store(workdir).load(net)
    assert again.domains == {}
    assert len(list((networks / "corrupt").glob("*.json"))) == 1


def test_valid_json_wrong_schema_or_bad_record_is_quarantined(workdir: Path) -> None:
    net = make_net()
    networks = workdir / "networks"
    networks.mkdir(parents=True)
    path = networks / f"{net.key}.json"
    path.write_text(json.dumps({"schema": 2, "network": {}}), encoding="utf-8")

    store = Store(workdir)
    profile = store.load(net)
    assert profile.schema == 1 and profile.domains == {}
    assert len(list((networks / "corrupt").glob(f"{net.key}-*.json"))) == 1

    # A bad domain inside an otherwise well-formed profile also quarantines.
    bad = profile_to_dict(profile)
    bad["domains"] = {"x.example.com": {"blocked": "yes", "confidence": 1.0, "method": "clean"}}
    path.write_text(json.dumps(bad), encoding="utf-8")
    fresh = Store(workdir)
    recovered = fresh.load(net)
    assert recovered.domains == {}
    assert len(list((networks / "corrupt").glob(f"{net.key}-*.json"))) == 2


def test_mismatched_network_key_is_quarantined(workdir: Path) -> None:
    net = make_net("aaaaaaaaaaaa")
    networks = workdir / "networks"
    networks.mkdir(parents=True)
    other = make_net("bbbbbbbbbbbb")
    path = networks / f"{net.key}.json"
    profile = NetworkProfile(
        schema=1,
        network=other,
        label="wrong",
        first_seen="",
        last_seen="",
        domains={},
        whitelist=set(),
        ip_blackhole=[],
    )
    path.write_text(json.dumps(profile_to_dict(profile)), encoding="utf-8")

    loaded = Store(workdir).load(net)
    assert loaded.network == net
    assert loaded.domains == {}
    assert len(list((networks / "corrupt").glob(f"{net.key}-*.json"))) == 1


def test_serializer_rejects_bad_shapes() -> None:
    with pytest.raises(ValueError):
        profile_from_dict({"schema": 1, "network": {"key": "x", "kind": "carrier-pigeon", "subnet": "s"}})
    with pytest.raises(ValueError):
        domain_from_dict({"blocked": True, "confidence": 0.5, "method": "magic"})
    with pytest.raises(ValueError):
        network_from_dict({"key": "../evil", "kind": "wifi", "subnet": "x"})


# ---------------------------------------------------------------------------
# list_networks, concurrency, atomicity, key safety
# ---------------------------------------------------------------------------


def test_list_networks_returns_valid_profiles_sorted(workdir: Path) -> None:
    store = Store(workdir)
    for key, ssid in [("cccccccccccc", "C"), ("aaaaaaaaaaaa", "A"), ("bbbbbbbbbbbb", "B")]:
        store.load(make_net(key, ssid=ssid))
    (workdir / "networks" / "dddddddddddd.json").write_text("not json", encoding="utf-8")

    profiles = Store(workdir).list_networks()
    assert [p.network.key for p in profiles] == [
        "aaaaaaaaaaaa",
        "bbbbbbbbbbbb",
        "cccccccccccc",
    ]
    # list_networks never modifies anything
    assert (workdir / "networks" / "dddddddddddd.json").exists()
    assert not (workdir / "networks" / "corrupt").exists()


def test_list_networks_empty_root(workdir: Path) -> None:
    assert Store(workdir / "does-not-exist").list_networks() == []


def test_concurrent_saves_do_not_interleave(workdir: Path) -> None:
    store = Store(workdir)
    net = make_net()
    store.load(net)
    base = store.load(net)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            for round_no in range(10):
                profile = NetworkProfile(
                    schema=1,
                    network=net,
                    label=f"worker-{index}-{round_no}",
                    first_seen=base.first_seen,
                    last_seen=base.last_seen,
                    domains={
                        f"h{i}.example.com": sample_record()
                        for i in range(index * 5 + round_no + 1)
                    },
                    whitelist=set(),
                    ip_blackhole=[],
                )
                store.save(profile)
        except BaseException as exc:  # pragma: no cover - failure reporting
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    path = workdir / "networks" / f"{net.key}.json"
    data = json.loads(path.read_text(encoding="utf-8"))  # never a torn file
    profile = profile_from_dict(data)
    assert profile.network == net
    assert profile.label.startswith("worker-")
    assert all(rec.blocked for rec in profile.domains.values())
    assert list((workdir / "networks").glob("*.tmp")) == []


def test_atomic_write_leaves_no_temp_files(workdir: Path) -> None:
    store = Store(workdir)
    net = make_net()
    store.load(net)
    store.record(net.key, "example.com", sample_record())
    store.add_whitelist(net.key, "example.com")
    assert list((workdir / "networks").glob("*")) == [
        workdir / "networks" / f"{net.key}.json"
    ]


def test_path_traversal_keys_are_rejected(workdir: Path) -> None:
    store = Store(workdir)
    for bad_key in ("../evil", "a/b", "a\\b", "", "..", "x" * 129, "key with space"):
        with pytest.raises(ValueError):
            store.load(make_net(bad_key))
    assert not (workdir / "evil.json").exists()

    profile = NetworkProfile(
        schema=1,
        network=make_net("../evil"),
        label="",
        first_seen="",
        last_seen="",
        domains={},
        whitelist=set(),
        ip_blackhole=[],
    )
    with pytest.raises(ValueError):
        store.save(profile)
