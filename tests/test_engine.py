"""Tests for core.engine: network switching, state machine, actions, persistence, thread."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from core.config import AppPaths, load_state
from core.contracts import DomainRecord, Health, NetworkId, NetworkProfile
from core.engine import EngineImpl, normalize_host_input
from core.ruleset import RuleSetWriter
from core.store import Store
from tests.fakes import CAMPUS_WIFI, FakeDetector, FakeProber, FakeSingBox

HOME_WIFI = NetworkId(
    key="home00000001",
    kind="wifi",
    ssid="HomeWiFi",
    bssid="aa:bb:cc:dd:ee:ff",
    gateway_mac="aa:bb:cc:dd:ee:01",
    subnet="192.168.1.0/24",
    dns=("192.168.1.1",),
)


class FakeObserver:
    def __init__(self) -> None:
        self.ticks = 0
        self.resets = 0

    async def tick(self) -> None:
        self.ticks += 1

    def reset(self) -> None:
        self.resets += 1


class ExplodingController(FakeSingBox):
    def start(self, net_key: str) -> None:
        raise RuntimeError("cannot spawn sing-box")


@dataclass
class Env:
    tmp_root: Path
    paths: AppPaths
    detector: FakeDetector
    store: Store
    ruleset: RuleSetWriter
    controller: FakeSingBox
    prober: FakeProber
    observer: FakeObserver
    engine: EngineImpl
    states: list[str]


def make_env(tmp_root: Path, *, net: NetworkId | None = CAMPUS_WIFI, controller=None,
             observer_factory=None, poll_interval: float = 5.0,
             observer_interval: float = 1.0, server_manager=None) -> Env:
    paths = AppPaths(tmp_root).ensure()
    detector = FakeDetector(net)
    store = Store(root=tmp_root)
    ruleset = RuleSetWriter(root=tmp_root / "rules")
    controller = controller or FakeSingBox()
    prober = FakeProber()
    observer = FakeObserver()
    states: list[str] = []
    engine = EngineImpl(
        detector,
        store,
        prober,
        ruleset,
        controller,
        paths=paths,
        observer_factory=(observer_factory if observer_factory is not None else (lambda: observer)),
        poll_interval=poll_interval,
        observer_interval=observer_interval,
        on_state_change=states.append,
        server_manager=server_manager,
    )
    return Env(tmp_root, paths, detector, store, ruleset, controller, prober, observer, engine, states)


def seed_blocked(store: Store, net: NetworkId, hosts: list[str], method: str = "sni-drop") -> None:
    store.load(net)
    for index, host in enumerate(hosts):
        store.record(
            net.key,
            host,
            DomainRecord(
                blocked=True,
                confidence=0.9,
                method=method,
                direct_ok=0,
                direct_fail=index + 1,
                proxy_ok=index + 1,
                proxy_fail=0,
                last_checked="2026-12-17T00:00:00Z",
            ),
        )


def rules_domains(rules_path: Path) -> list[str]:
    payload = json.loads(rules_path.read_text(encoding="utf-8"))
    return payload["rules"][0]["domain_suffix"]


@pytest.fixture
def tmp_root():
    base = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-engine-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def env(tmp_root):
    return make_env(tmp_root)


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("steamcommunity.com", "steamcommunity.com"),
        ("SteamCommunity.COM.", "steamcommunity.com"),
        ("https://store.epicgames.com/en-US/p/foo?x=1", "store.epicgames.com"),
        ("store.epicgames.com:443", "store.epicgames.com"),
        ("user:pass@api.steampowered.com/path", "api.steampowered.com"),
        ("  Example.COM  ", "example.com"),
    ],
)
def test_normalize_host_input(raw, expected):
    assert normalize_host_input(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "localhost", "127.0.0.1", "https://93.184.216.34/", "http://[::1]/", "*.example.com", "a b.com"],
)
def test_normalize_host_input_rejects_invalid(raw):
    with pytest.raises(ValueError):
        normalize_host_input(raw)


# ---------------------------------------------------------------------------
# First poll, rules, state
# ---------------------------------------------------------------------------


def test_first_poll_starts_tunnel_writes_rules_and_is_active(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com", "store.steampowered.com"])

    env.engine.poll_once()

    assert env.detector.calls == 1
    assert env.controller.started_with == [CAMPUS_WIFI.key]
    assert env.controller.stops == 0
    assert env.controller.running is True
    assert env.engine.current_network() == CAMPUS_WIFI
    assert env.engine.state == "active"
    assert env.engine.blocked_count() == 2
    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_path.exists()
    assert rules_domains(rules_path) == ["steamcommunity.com", "store.steampowered.com"]
    assert env.states[-1] == "active"
    assert env.observer.resets == 1


def test_first_poll_empty_profile_is_idle(env):
    env.engine.poll_once()

    assert env.controller.started_with == [CAMPUS_WIFI.key]
    assert env.engine.state == "idle"
    assert env.engine.blocked_count() == 0
    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_path.exists()
    assert rules_domains(rules_path) == []
    assert env.states[-1] == "idle"


def test_whitelisted_blocked_host_stays_out_of_rules(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com", "api.steampowered.com"])
    env.store.add_whitelist(CAMPUS_WIFI.key, "api.steampowered.com")

    env.engine.poll_once()

    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_domains(rules_path) == ["steamcommunity.com"]
    assert env.engine.blocked_count() == 1
    assert env.engine.state == "active"


# ---------------------------------------------------------------------------
# Network switch isolation (R3)
# ---------------------------------------------------------------------------


def test_network_change_stops_old_starts_new_and_keeps_rules_isolated(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    seed_blocked(env.store, HOME_WIFI, ["tracking.epicgames.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    rules_a = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    profile_a = env.paths.networks_dir / f"{CAMPUS_WIFI.key}.json"
    rules_a_before = rules_a.read_bytes()
    profile_a_before = profile_a.read_bytes()

    env.detector.net = HOME_WIFI
    env.engine.poll_once()

    assert env.controller.stops == 1
    assert env.controller.started_with == [CAMPUS_WIFI.key, HOME_WIFI.key]
    assert env.controller.running is True
    assert env.engine.current_network() == HOME_WIFI
    assert env.engine.state == "active"
    assert env.engine.blocked_count() == 1
    rules_b = env.paths.rules_dir / f"{HOME_WIFI.key}.json"
    assert rules_domains(rules_b) == ["tracking.epicgames.com"]
    # Network A's files are byte-for-byte untouched.
    assert rules_a.read_bytes() == rules_a_before
    assert profile_a.read_bytes() == profile_a_before
    assert rules_domains(rules_a) == ["steamcommunity.com"]
    assert env.observer.resets == 2


def test_network_change_to_blank_profile_is_idle_and_does_not_inherit(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    env.detector.net = HOME_WIFI  # no profile seeded -> blank auto-created
    env.engine.poll_once()

    assert env.engine.state == "idle"
    assert env.engine.blocked_count() == 0
    rules_b = env.paths.rules_dir / f"{HOME_WIFI.key}.json"
    assert rules_domains(rules_b) == []
    assert env.controller.started_with == [CAMPUS_WIFI.key, HOME_WIFI.key]

    # Returning to A restores its rules.
    env.detector.net = CAMPUS_WIFI
    env.engine.poll_once()
    assert env.engine.state == "active"
    assert env.engine.blocked_count() == 1
    assert env.controller.started_with == [CAMPUS_WIFI.key, HOME_WIFI.key, CAMPUS_WIFI.key]


def test_same_network_does_not_restart_tunnel(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    env.engine.poll_once()
    env.engine.poll_once()

    assert env.controller.started_with == [CAMPUS_WIFI.key]
    assert env.controller.stops == 0
    assert env.detector.calls == 3
    assert env.observer.resets == 1


def test_network_lost_stops_controller_and_is_idle(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    env.detector.net = None
    env.engine.poll_once()

    assert env.controller.stops == 1
    assert env.controller.running is False
    assert env.engine.current_network() is None
    assert env.engine.state == "idle"
    assert env.engine.blocked_count() == 0

    env.detector.net = CAMPUS_WIFI
    env.engine.poll_once()
    assert env.engine.state == "active"
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]


# ---------------------------------------------------------------------------
# pause / resume
# ---------------------------------------------------------------------------


def test_pause_resume_call_order_and_state(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    env.engine.pause()
    assert env.engine.state == "paused"
    assert env.controller.stops == 1
    assert env.controller.running is False
    assert env.states[-1] == "paused"

    # Polling while paused does not restart sing-box.
    env.engine.poll_once()
    assert env.controller.started_with == [CAMPUS_WIFI.key]
    assert env.controller.running is False
    assert env.engine.state == "paused"

    # pause() again is a no-op.
    env.engine.pause()
    assert env.controller.stops == 1

    env.engine.resume()
    assert env.engine.state == "active"
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]
    assert env.controller.running is True
    assert env.engine.blocked_count() == 1

    # resume() when not paused is a no-op.
    env.engine.resume()
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]


def test_pause_resume_no_network(env):
    env.detector.net = None
    env.engine.poll_once()
    assert env.engine.state == "idle"

    env.engine.pause()
    assert env.engine.state == "paused"
    env.engine.resume()
    assert env.engine.state == "idle"
    assert env.controller.started_with == []


def test_pause_persisted_across_engine_restart(tmp_root):
    first = make_env(tmp_root)
    seed_blocked(first.store, CAMPUS_WIFI, ["steamcommunity.com"])
    first.engine.poll_once()
    first.engine.pause()

    state = load_state(first.paths)
    assert state["paused"] is True
    assert state["last_network_key"] == CAMPUS_WIFI.key

    second = make_env(tmp_root)
    second.engine.poll_once()

    assert second.engine.state == "paused"
    assert second.engine.current_network() == CAMPUS_WIFI
    assert second.controller.started_with == []
    rules_path = second.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_domains(rules_path) == ["steamcommunity.com"]

    second.engine.resume()
    assert second.engine.state == "active"
    assert second.controller.started_with == [CAMPUS_WIFI.key]


def test_state_persisted_indicates_unclean_then_clean_shutdown(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    state = load_state(env.paths)
    assert state["last_network_key"] == CAMPUS_WIFI.key
    assert state["paused"] is False
    assert state["clean_shutdown"] is False

    env.engine.shutdown()
    state2 = load_state(env.paths)
    assert state2["clean_shutdown"] is True
    assert env.controller.stops == 1
    assert env.controller.running is False


# ---------------------------------------------------------------------------
# force_proxy / never_proxy / reload_rules / restart_tunnel
# ---------------------------------------------------------------------------


def test_force_proxy_adds_record_updates_rules_and_reloads(env):
    env.engine.poll_once()
    assert env.engine.state == "idle"

    env.engine.force_proxy("https://Store.EpicGames.com/some/path")

    host = "store.epicgames.com"
    profile = env.store.load(CAMPUS_WIFI)
    assert host in profile.domains
    rec = profile.domains[host]
    assert rec.blocked is True
    assert rec.confidence == 1.0
    assert rec.method == "manual"
    assert rec.last_checked
    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert "store.epicgames.com" in rules_domains(rules_path)
    assert env.controller.reloads == 1
    assert env.engine.state == "active"
    assert env.engine.blocked_count() == 1
    assert env.states[-1] == "active"

    env.engine.force_proxy("foo.example.com:443")
    assert env.controller.reloads == 2
    assert rules_domains(rules_path) == ["foo.example.com", "store.epicgames.com"]
    assert env.engine.blocked_count() == 2


def test_force_proxy_rejects_invalid_and_requires_network(env):
    env.engine.poll_once()
    with pytest.raises(ValueError):
        env.engine.force_proxy("not a domain")
    with pytest.raises(ValueError):
        env.engine.force_proxy("http://127.0.0.1/")
    assert env.controller.reloads == 0

    env.detector.net = None
    env.engine.poll_once()
    with pytest.raises(RuntimeError):
        env.engine.force_proxy("steamcommunity.com")
    with pytest.raises(RuntimeError):
        env.engine.never_proxy("steamcommunity.com")


def test_never_proxy_and_force_proxy_toggle_whitelist(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com", "api.steampowered.com"])
    env.engine.poll_once()
    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_domains(rules_path) == ["api.steampowered.com", "steamcommunity.com"]

    env.engine.never_proxy("SteamCommunity.com")
    assert "steamcommunity.com" in env.store.whitelist(CAMPUS_WIFI.key)
    assert rules_domains(rules_path) == ["api.steampowered.com"]
    assert env.engine.blocked_count() == 1
    assert env.controller.reloads == 1
    assert env.engine.state == "active"

    # force_proxy on a whitelisted host removes it from the whitelist again.
    env.engine.force_proxy("steamcommunity.com")
    assert "steamcommunity.com" not in env.store.whitelist(CAMPUS_WIFI.key)
    assert rules_domains(rules_path) == ["api.steampowered.com", "steamcommunity.com"]
    assert env.engine.blocked_count() == 2
    assert env.controller.reloads == 2
    profile = env.store.load(CAMPUS_WIFI)
    assert profile.domains["steamcommunity.com"].blocked is True
    assert profile.domains["steamcommunity.com"].confidence == 1.0

    # never_proxy for a host that was never blocked: whitelisted, rules unchanged.
    env.engine.never_proxy("example.com")
    assert "example.com" in env.store.whitelist(CAMPUS_WIFI.key)
    assert rules_domains(rules_path) == ["api.steampowered.com", "steamcommunity.com"]
    assert env.controller.reloads == 3

    # Whitelisting the last blocked host empties the rule set -> idle.
    env.engine.never_proxy("api.steampowered.com")
    env.engine.never_proxy("steamcommunity.com")
    assert rules_domains(rules_path) == []
    assert env.engine.blocked_count() == 0
    assert env.engine.state == "idle"
    assert env.controller.reloads == 5


def test_actions_while_paused_write_rules_but_do_not_reload(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    env.engine.pause()
    reloads_before = env.controller.reloads

    env.engine.force_proxy("store.epicgames.com")
    env.engine.never_proxy("steamcommunity.com")
    env.engine.reload_rules()

    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_domains(rules_path) == ["store.epicgames.com"]
    assert env.controller.reloads == reloads_before
    assert env.engine.state == "paused"

    env.engine.resume()
    assert env.engine.state == "active"
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]
    assert env.controller.reloads == reloads_before  # resume starts fresh with written rules


def test_reload_rules_rewrites_from_store(env):
    env.engine.poll_once()
    assert env.engine.state == "idle"
    env.store.record(
        CAMPUS_WIFI.key,
        "newly.example.com",
        DomainRecord(blocked=True, confidence=0.8, method="sni-drop"),
    )

    env.engine.reload_rules()

    rules_path = env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json"
    assert rules_domains(rules_path) == ["newly.example.com"]
    assert env.controller.reloads == 1
    assert env.engine.state == "active"
    assert env.engine.blocked_count() == 1


def test_reload_rules_without_network_is_noop(env):
    env.engine.reload_rules()
    assert env.controller.reloads == 0


def test_restart_tunnel(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.controller.started_with == [CAMPUS_WIFI.key]

    env.engine.restart_tunnel()
    assert env.controller.stops == 1
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]
    assert env.engine.state == "active"

    env.engine.pause()
    env.engine.restart_tunnel()
    assert env.controller.running is False
    assert env.engine.state == "paused"
    assert env.controller.started_with == [CAMPUS_WIFI.key, CAMPUS_WIFI.key]


# ---------------------------------------------------------------------------
# health, error states, diagnostics
# ---------------------------------------------------------------------------


def test_health_false_sets_vm_down_and_recovers(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    env.controller._health = Health(vm_reachable=False, rtt_ms=None, last_check="2026-12-17T01:00:00Z")
    env.engine.poll_once()
    assert env.engine.state == "vm-down"
    # Tunnel process is still running; rules are intact.
    assert env.controller.running is True
    assert env.engine.blocked_count() == 1
    assert env.engine.diagnostics()["vm_reachable"] is False

    env.controller._health = Health(vm_reachable=True, rtt_ms=48, last_check="2026-12-17T01:00:05Z")
    env.engine.poll_once()
    assert env.engine.state == "active"
    assert env.engine.diagnostics()["vm_reachable"] is True
    assert env.engine.diagnostics()["vm_rtt_ms"] == 48


def test_vm_down_takes_precedence_over_idle(env):
    env.engine.poll_once()
    assert env.engine.state == "idle"
    env.controller._health = Health(vm_reachable=False, rtt_ms=None, last_check="2026-12-17T01:00:00Z")
    env.engine.poll_once()
    assert env.engine.state == "vm-down"


def test_controller_error_state(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    assert env.engine.state == "active"

    env.controller.state = "error"
    env.controller.last_error = "sing-box exited (code 1) and exceeded 5 restart attempts"
    env.engine.poll_once()

    assert env.engine.state == "error"
    diag = env.engine.diagnostics()
    assert diag["state"] == "error"
    assert "exceeded" in diag["last_error"]
    assert env.states[-1] == "error"

    env.controller.state = "running"
    env.controller.last_error = None
    env.engine.poll_once()
    assert env.engine.state == "active"


def test_controller_start_failure_sets_error(tmp_root):
    env = make_env(tmp_root, controller=ExplodingController())
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])

    env.engine.poll_once()

    assert env.engine.state == "error"
    assert "controller start failed" in (env.engine.diagnostics()["last_error"] or "")


def test_diagnostics_summary(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()

    diag = env.engine.diagnostics()

    assert diag["state"] == "active"
    assert diag["paused"] is False
    assert diag["network_key"] == CAMPUS_WIFI.key
    assert diag["network_label"] == "Campus-WiFi"
    assert diag["network_kind"] == "wifi"
    assert diag["subnet"] == "10.20.0.0/22"
    assert diag["blocked_count"] == 1
    assert diag["vm_reachable"] is True
    assert diag["vm_rtt_ms"] == 48
    assert diag["controller_started"] is True
    assert diag["last_error"] is None
    assert diag["rules_path"] == str(env.paths.rules_dir / f"{CAMPUS_WIFI.key}.json")
    assert diag["thread_alive"] is False
    json.dumps(diag)  # must be serialisable for "Copy diagnostics"


# ---------------------------------------------------------------------------
# observer wiring / availability
# ---------------------------------------------------------------------------


def test_observer_reset_on_switch_and_not_on_same_network(env):
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    seed_blocked(env.store, HOME_WIFI, ["tracking.epicgames.com"])
    env.engine.poll_once()
    assert env.observer.resets == 1

    env.engine.poll_once()
    assert env.observer.resets == 1

    env.detector.net = HOME_WIFI
    env.engine.poll_once()
    assert env.observer.resets == 2


def test_observer_unavailable_is_skipped(tmp_root):
    def unavailable():
        raise ImportError("core.observer not installed yet")

    env = make_env(tmp_root, observer_factory=unavailable)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])

    env.engine.poll_once()

    assert env.engine.state == "active"
    assert env.engine._get_observer() is None


def test_default_observer_factory_does_not_break_poll(tmp_root):
    """With observer_factory=None the lazy import must never crash polling."""

    paths = AppPaths(tmp_root).ensure()
    detector = FakeDetector(CAMPUS_WIFI)
    store = Store(root=tmp_root)
    ruleset = RuleSetWriter(root=tmp_root / "rules")
    controller = FakeSingBox()
    seed_blocked(store, CAMPUS_WIFI, ["steamcommunity.com"])
    engine = EngineImpl(detector, store, FakeProber(), ruleset, controller, paths=paths)

    engine.poll_once()
    assert engine.state == "active"
    assert engine._get_observer() is None or hasattr(engine._get_observer(), "tick")


# ---------------------------------------------------------------------------
# background thread
# ---------------------------------------------------------------------------


def test_background_thread_polls_drives_observer_and_shutdown(tmp_root):
    env = make_env(tmp_root, poll_interval=0.02, observer_interval=0.02)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])

    env.engine.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if env.detector.calls >= 2 and env.observer.ticks >= 1 and env.engine.state == "active":
            break
        time.sleep(0.01)

    assert env.detector.calls >= 2
    assert env.observer.ticks >= 1
    assert env.controller.started_with == [CAMPUS_WIFI.key]
    assert env.engine.state == "active"
    thread = env.engine._thread
    assert thread is not None and thread.is_alive()
    assert env.engine.diagnostics()["thread_alive"] is True

    env.engine.shutdown()
    assert env.controller.stops == 1
    assert env.controller.running is False
    assert thread is not None
    thread.join(timeout=2.0)
    assert not thread.is_alive()
    state = load_state(env.paths)
    assert state["clean_shutdown"] is True
    assert state["last_network_key"] == CAMPUS_WIFI.key


def test_observer_not_ticked_while_paused(tmp_root):
    env = make_env(tmp_root, poll_interval=0.02, observer_interval=0.02)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.start()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and env.observer.ticks < 1:
        time.sleep(0.01)
    assert env.observer.ticks >= 1

    env.engine.pause()
    time.sleep(0.06)
    ticks_at_pause = env.observer.ticks
    time.sleep(0.15)
    assert env.observer.ticks == ticks_at_pause
    env.engine.shutdown()


# ---------------------------------------------------------------------------
# target server settings
# ---------------------------------------------------------------------------


class FakeServerManager:
    def __init__(self) -> None:
        self.values = {
            "ip": "203.0.113.7",
            "port": "443",
            "uuid": "",
            "public_key": "",
            "short_id": "",
            "sni": "www.microsoft.com",
            "flow": "xtls-rprx-vision",
            "utls_fingerprint": "chrome",
        }
        self.applied: list[dict] = []
        self.error: Exception | None = None

    def current(self) -> dict:
        return dict(self.values)

    def apply(self, values: dict) -> dict:
        if self.error is not None:
            raise self.error
        self.applied.append(dict(values))
        return {"ip": values["ip"], "port": values["port"]}


def test_server_settings_without_manager_is_empty_and_raises_on_update(tmp_root):
    env = make_env(tmp_root)
    assert env.engine.server_settings() == {}
    with pytest.raises(ValueError, match="not supported"):
        env.engine.update_server_settings({"ip": "198.51.100.4"})


def test_update_server_settings_applies_and_reloads_active_tunnel(tmp_root):
    manager = FakeServerManager()
    env = make_env(tmp_root, server_manager=manager)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    reloads_before = env.controller.reloads

    values = dict(manager.values, ip="198.51.100.42", port="8443")
    summary = env.engine.update_server_settings(values)

    assert env.engine.server_settings()["ip"] == "203.0.113.7"  # engine reads manager
    assert manager.applied == [values]
    assert summary == {"ip": "198.51.100.42", "port": "8443"}
    assert env.controller.reloads == reloads_before + 1
    assert env.engine.state == "active"


def test_update_server_settings_while_paused_does_not_reload(tmp_root):
    manager = FakeServerManager()
    env = make_env(tmp_root, server_manager=manager)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    env.engine.pause()
    reloads_before = env.controller.reloads

    env.engine.update_server_settings(dict(manager.values, ip="198.51.100.42"))

    assert manager.applied
    assert env.controller.reloads == reloads_before
    assert env.engine.state == "paused"


def test_update_server_settings_before_network_does_not_reload(tmp_root):
    manager = FakeServerManager()
    env = make_env(tmp_root, net=None, server_manager=manager)

    env.engine.update_server_settings(dict(manager.values, ip="198.51.100.42"))

    assert manager.applied
    assert env.controller.reloads == 0


def test_update_server_settings_propagates_validation_error_without_reload(tmp_root):
    manager = FakeServerManager()
    manager.error = ValueError("Port must be between 1 and 65535")
    env = make_env(tmp_root, server_manager=manager)
    seed_blocked(env.store, CAMPUS_WIFI, ["steamcommunity.com"])
    env.engine.poll_once()
    reloads_before = env.controller.reloads

    with pytest.raises(ValueError, match="Port must be between"):
        env.engine.update_server_settings(dict(manager.values, port="0"))

    assert env.controller.reloads == reloads_before
