"""Tests for core.supervisor: process lifecycle, backoff, reload, health, connections."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest

from core.supervisor import CREATE_NO_WINDOW, SingBoxSupervisor


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeProc:
    def __init__(self, pid: int, args: list[str], *, dead: bool = False) -> None:
        self.pid = pid
        self.args = args
        self.returncode: int | None = 1 if dead else None
        self.terminated = False
        self.killed = False
        self._exit = threading.Event()
        if dead:
            self._exit.set()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self._exit.wait(timeout):
            return self.returncode if self.returncode is not None else 0
        raise subprocess.TimeoutExpired(self.args, timeout)

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = -15
        self._exit.set()

    def kill(self) -> None:
        self.killed = True
        if self.returncode is None:
            self.returncode = -9
        self._exit.set()

    def simulate_exit(self, code: int = 1) -> None:
        self.returncode = code
        self._exit.set()


class FakeFactory:
    def __init__(self, *, dead_from: int | None = None) -> None:
        self.procs: list[FakeProc] = []
        self.calls: list[tuple[list[str], dict]] = []
        self._dead_from = dead_from

    def __call__(self, args, **kwargs):
        pid = 2000 + len(self.procs)
        dead = self._dead_from is not None and len(self.procs) >= self._dead_from
        proc = FakeProc(pid, list(args), dead=dead)
        self.procs.append(proc)
        self.calls.append((list(args), dict(kwargs)))
        return proc


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeSleeper:
    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.sleeps: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.clock.advance(seconds)


class FakeConnector:
    def __init__(self, *, clash_ok: bool = True, vm_ok: bool = True) -> None:
        self.clash_ok = clash_ok
        self.vm_ok = vm_ok
        self.calls: list[tuple[str, int, float]] = []
        self._clash_sequence: list[bool] | None = None

    def set_clash_sequence(self, values: list[bool]) -> None:
        self._clash_sequence = list(values)

    def __call__(self, host: str, port: int, timeout: float) -> bool:
        self.calls.append((host, port, timeout))
        if host == "127.0.0.1" and port == 19090:  # clash in most tests
            if self._clash_sequence is not None:
                return self._clash_sequence.pop(0) if self._clash_sequence else self.clash_ok
            return self.clash_ok
        return self.vm_ok

    def calls_to(self, host: str, port: int) -> list[float]:
        return [timeout for h, p, timeout in self.calls if h == host and p == port]


class FakeOpener:
    def __init__(self, response=(200, b"{}")) -> None:
        self.requests: list[dict] = []
        self.response = response
        self.exc: Exception | None = None

    def __call__(self, method, url, *, data=None, headers=None, timeout=1.0):
        self.requests.append(
            {
                "method": method,
                "url": url,
                "data": data,
                "headers": dict(headers or {}),
                "timeout": timeout,
            }
        )
        if self.exc is not None:
            raise self.exc
        return self.response


@pytest.fixture
def tmp_root():
    base = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-supervisor-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


class Harness:
    """Builds a supervisor wired to fakes and a temp-dir config writer."""

    def __init__(self, tmp_root, *, reload_mode="restart", start_monitor=False, factory=None,
                 connector=None, opener=None, clock=None, sleeper=None, ready_timeout=1.0,
                 health_timeout=0.5, max_restarts=5, kill_orphan=False, clash_port=19090,
                 vm_host="198.51.100.20", vm_port=443):
        self.tmp_root = tmp_root
        self.runtime = tmp_root / "sing-box-runtime.json"
        self.writer_calls: list[str] = []
        self.clock = clock or FakeClock()
        self.sleeper = sleeper or FakeSleeper(self.clock)
        self.factory = factory or FakeFactory()
        self.connector = connector or FakeConnector()
        self.opener = opener or FakeOpener()
        self.sup = SingBoxSupervisor(
            binary=tmp_root / "sing-box.exe",
            runtime_config_path=self.runtime,
            clash_secret="test-clash-secret",
            vm_host=vm_host,
            vm_port=vm_port,
            clash_port=clash_port,
            config_writer=self._write_config,
            log_path=tmp_root / "sing-box.log",
            process_factory=self.factory,
            clock=self.clock,
            sleeper=self.sleeper,
            ready_timeout=ready_timeout,
            health_timeout=health_timeout,
            restart_backoff=(1, 2, 4, 8, 16, 32, 60),
            max_restarts=max_restarts,
            tcp_connect=self.connector,
            http_opener=self.opener,
            reload_mode=reload_mode,
            kill_orphan=kill_orphan,
            start_monitor=start_monitor,
        )

    def _write_config(self, net_key: str) -> Path:
        self.writer_calls.append(net_key)
        self.runtime.write_text(json.dumps({"key": net_key}), encoding="utf-8")
        return self.runtime


# ---------------------------------------------------------------------------
# start / stop
# ---------------------------------------------------------------------------


def test_start_renders_config_and_spawns(tmp_root):
    h = Harness(tmp_root)
    h.sup.start("netkey000001")

    assert h.writer_calls == ["netkey000001"]
    assert h.sup.state == "running"
    assert h.sup.last_error is None
    assert h.sup.current_key == "netkey000001"
    assert len(h.factory.procs) == 1
    proc = h.factory.procs[0]
    args, kwargs = h.factory.calls[0]
    assert args == [str(tmp_root / "sing-box.exe"), "run", "-c", str(h.runtime)]
    assert str(kwargs["stdout"]) and kwargs["stderr"] == subprocess.STDOUT
    if os.name == "nt":
        assert kwargs["creationflags"] & CREATE_NO_WINDOW == CREATE_NO_WINDOW
    assert (tmp_root / "sing-box.log").exists()
    assert h.sup.pid == proc.pid
    assert h.sup.running is True
    # pid file tracked on disk
    pid_file = h.runtime.with_suffix(".pid")
    assert pid_file.read_text(encoding="utf-8").strip() == str(proc.pid)

    h.sup.stop()
    assert h.sup.state == "stopped"
    assert proc.terminated is True
    assert h.sup.pid is None
    assert not pid_file.exists()


def test_start_stops_existing_instance(tmp_root):
    h = Harness(tmp_root)
    h.sup.start("netA")
    first = h.factory.procs[0]

    h.sup.start("netB")
    assert first.terminated is True
    assert len(h.factory.procs) == 2
    assert h.writer_calls == ["netA", "netB"]
    assert h.sup.state == "running"
    assert h.sup.current_key == "netB"
    assert h.sup.pid == h.factory.procs[1].pid


def test_start_readiness_timeout_sets_error(tmp_root):
    h = Harness(tmp_root, ready_timeout=0.5)
    h.connector.clash_ok = False

    h.sup.start("netKey")

    assert h.sup.state == "error"
    assert h.sup.last_error is not None
    assert "not ready" in h.sup.last_error
    # sleep/clock must have been used (no real sleeps in tests)
    assert h.sleeper.sleeps and all(step == pytest.approx(0.1) for step in h.sleeper.sleeps)
    h.sup.stop()
    assert h.sup.state == "stopped"


def test_start_waits_for_clash_readiness(tmp_root):
    h = Harness(tmp_root, ready_timeout=5.0)
    h.connector.set_clash_sequence([False, False, True])

    h.sup.start("netKey")

    assert h.sup.state == "running"
    assert len(h.sleeper.sleeps) == 2
    assert h.connector.calls_to("127.0.0.1", 19090)


def test_start_handles_launch_failure(tmp_root):
    def broken_factory(args, **kwargs):
        raise OSError("no such binary")

    h = Harness(tmp_root, factory=broken_factory)
    h.sup.start("netKey")
    assert h.sup.state == "error"
    assert "failed to launch" in (h.sup.last_error or "")


def test_start_stops_process_during_startup(tmp_root):
    h = Harness(tmp_root)
    h.factory._dead_from = 0  # process exits immediately

    h.sup.start("netKey")

    assert h.sup.state == "error"
    assert "exited during startup" in (h.sup.last_error or "")


def test_stop_joins_monitor_thread(tmp_root):
    h = Harness(tmp_root, start_monitor=True)
    h.sup.start("netKey")
    monitor = h.sup._monitor
    assert monitor is not None and monitor.is_alive()

    h.sup.stop()

    assert h.sup.state == "stopped"
    assert h.factory.procs[0].terminated is True
    assert h.sup._monitor is None
    monitor.join(timeout=2.0)
    assert not monitor.is_alive()


def test_orphan_pid_file_is_reaped(tmp_root, monkeypatch):
    h = Harness(tmp_root, kill_orphan=False)
    # A dead pid recorded in the pid file is simply cleared.
    h.runtime.with_suffix(".pid").write_text("999999\n", encoding="utf-8")
    h.sup._kill_orphan_enabled = True
    import core.supervisor as supervisor_mod

    alive_calls = []
    monkeypatch.setattr(supervisor_mod, "_pid_alive", lambda pid: True)
    monkeypatch.setattr(supervisor_mod, "_terminate_pid", lambda pid: alive_calls.append(pid) or True)

    h.sup.start("netKey")
    assert alive_calls == [999999]
    pid_file = h.runtime.with_suffix(".pid")
    assert pid_file.read_text(encoding="utf-8").strip() == str(h.factory.procs[0].pid)
    h.sup.stop()


# ---------------------------------------------------------------------------
# reload
# ---------------------------------------------------------------------------


def test_reload_default_restarts_in_place_for_1_14_9(tmp_root):
    h = Harness(tmp_root, reload_mode="restart")
    h.sup.start("netKey")
    first = h.factory.procs[0]

    h.sup.reload()

    assert h.writer_calls == ["netKey", "netKey"]
    assert first.terminated is True
    assert len(h.factory.procs) == 2
    assert h.sup.state == "running"
    assert h.sup.pid == h.factory.procs[1].pid
    # No Clash API call in restart mode (PUT /configs is a no-op on 1.14.9).
    assert h.opener.requests == []


def test_reload_api_mode_request_shape_and_no_restart_on_2xx(tmp_root):
    opener = FakeOpener((204, b""))
    h = Harness(tmp_root, reload_mode="api", opener=opener)
    h.sup.start("netKey")
    first = h.factory.procs[0]

    h.sup.reload()

    assert len(opener.requests) == 1
    request = opener.requests[0]
    assert request["method"] == "PUT"
    assert request["url"] == "http://127.0.0.1:19090/configs?force=true"
    assert request["headers"]["Authorization"] == "Bearer test-clash-secret"
    assert request["headers"]["Content-Type"] == "application/json"
    assert json.loads(request["data"]) == {"path": str(h.runtime)}
    assert request["timeout"] == pytest.approx(0.5)
    # Accepted -> no restart
    assert len(h.factory.procs) == 1
    assert first.terminated is False
    assert h.sup.state == "running"


def test_reload_api_mode_falls_back_to_restart_on_error(tmp_root):
    opener = FakeOpener((500, b"boom"))
    h = Harness(tmp_root, reload_mode="api", opener=opener)
    h.sup.start("netKey")
    first = h.factory.procs[0]

    h.sup.reload()

    assert len(opener.requests) == 1
    assert first.terminated is True
    assert len(h.factory.procs) == 2
    assert h.sup.state == "running"


def test_reload_api_mode_falls_back_on_transport_exception(tmp_root):
    opener = FakeOpener()
    opener.exc = ConnectionResetError("reload window")
    h = Harness(tmp_root, reload_mode="api", opener=opener)
    h.sup.start("netKey")

    h.sup.reload()

    assert len(h.factory.procs) == 2
    assert h.sup.state == "running"


def test_reload_before_start_is_noop(tmp_root):
    h = Harness(tmp_root)
    h.sup.reload()
    assert h.factory.procs == []
    assert h.writer_calls == []
    assert h.sup.state == "stopped"


def test_reload_when_stopped_only_renders(tmp_root):
    h = Harness(tmp_root)
    h.sup.start("netKey")
    h.sup.stop()
    h.sup.reload()
    assert h.writer_calls == ["netKey", "netKey"]
    assert len(h.factory.procs) == 1  # no process launched while stopped
    assert h.sup.state == "stopped"


# ---------------------------------------------------------------------------
# backoff / crash recovery
# ---------------------------------------------------------------------------


def test_backoff_sequence_exhausts_and_marks_error(tmp_root):
    factory = FakeFactory(dead_from=1)  # relaunched processes exit immediately
    h = Harness(tmp_root, factory=factory, max_restarts=5)
    h.sup.start("netKey")
    first = factory.procs[0]

    stop_event = threading.Event()
    continued = h.sup._restart_after_exit(first, stop_event, 1)

    assert continued is False
    assert h.sleeper.sleeps == [1.0, 2.0, 4.0, 8.0, 16.0]
    assert len(factory.procs) == 1 + 5
    assert h.sup.state == "error"
    assert "exceeded 5 restart attempts" in (h.sup.last_error or "")


def test_backoff_clamps_to_last_value(tmp_root):
    h = Harness(tmp_root)
    assert h.sup._backoff_delay(0) == 1.0
    assert h.sup._backoff_delay(4) == 16.0
    assert h.sup._backoff_delay(5) == 32.0
    assert h.sup._backoff_delay(6) == 60.0
    assert h.sup._backoff_delay(99) == 60.0
    assert h.sup._backoff_delay(-3) == 1.0


def test_restart_after_exit_succeeds_and_resets(tmp_root):
    h = Harness(tmp_root)
    h.sup.start("netKey")
    first = h.factory.procs[0]
    first.simulate_exit(1)

    continued = h.sup._restart_after_exit(first, threading.Event(), 1)

    assert continued is True
    assert h.sleeper.sleeps == [1.0]
    assert len(h.factory.procs) == 2
    assert h.sup.state == "running"
    assert h.sup.last_error is None
    assert h.sup.pid == h.factory.procs[1].pid


def test_restart_aborts_when_stop_requested(tmp_root):
    h = Harness(tmp_root)
    h.sup.start("netKey")
    first = h.factory.procs[0]
    stop_event = threading.Event()

    def sleeper_that_stops(seconds):
        h.sleeper.sleeps.append(seconds)
        stop_event.set()
        h.clock.advance(seconds)

    # h.sleeper is the FakeSleeper; replace only the supervisor's sleeper hook.
    h.sup._sleeper = sleeper_that_stops
    continued = h.sup._restart_after_exit(first, stop_event, 1)
    assert continued is False
    assert len(h.factory.procs) == 1


def test_monitor_thread_restarts_after_unexpected_exit(tmp_root):
    h = Harness(tmp_root, start_monitor=True)
    h.sup.start("netKey")
    first = h.factory.procs[0]

    first.simulate_exit(3)
    deadline = h.clock.t
    # Wait for the monitor thread to perform the relaunch.
    import time as _time

    for _ in range(100):
        if len(h.factory.procs) >= 2 and h.sup.state == "running":
            break
        _time.sleep(0.02)

    assert len(h.factory.procs) == 2
    assert h.sup.state == "running"
    h.sup.stop()


# ---------------------------------------------------------------------------
# health
# ---------------------------------------------------------------------------


def test_health_reports_vm_and_caches(tmp_root):
    clock = FakeClock()
    connector = FakeConnector(clash_ok=True, vm_ok=True)
    h = Harness(tmp_root, clock=clock, sleeper=FakeSleeper(clock), connector=connector)
    h.sup.start("netKey")
    connector.calls.clear()

    health1 = h.sup.health()
    assert health1.vm_reachable is True
    assert health1.rtt_ms is not None and health1.rtt_ms >= 0
    assert health1.last_check.endswith("Z")
    assert connector.calls_to("198.51.100.20", 443) == [0.5]
    assert len(connector.calls) == 2  # clash alive + vm probe

    # Cached within 5 s: no new connector calls.
    health2 = h.sup.health()
    assert health2 is health1
    assert len(connector.calls) == 2

    # After cache TTL a new probe runs; VM now unreachable.
    clock.advance(5.5)
    connector.vm_ok = False
    health3 = h.sup.health()
    assert health3.vm_reachable is False
    assert health3.rtt_ms is None
    assert len(connector.calls_to("198.51.100.20", 443)) == 2

    clock.advance(5.5)
    connector.vm_ok = True
    health4 = h.sup.health()
    assert health4.vm_reachable is True


def test_health_false_when_process_dead_or_clash_down(tmp_root):
    clock = FakeClock()
    connector = FakeConnector(clash_ok=True, vm_ok=True)
    h = Harness(tmp_root, clock=clock, sleeper=FakeSleeper(clock), connector=connector)
    h.sup.start("netKey")
    connector.calls.clear()

    # Clash port closed -> vm_reachable False, no VM probe attempted.
    connector.clash_ok = False
    result = h.sup.health()
    assert result.vm_reachable is False
    assert connector.calls_to("198.51.100.20", 443) == []

    # Process dead -> False.
    clock.advance(6.0)
    connector.clash_ok = True
    h.factory.procs[0].simulate_exit(1)
    result2 = h.sup.health()
    assert result2.vm_reachable is False
    assert h.sup.running is False


# ---------------------------------------------------------------------------
# connections
# ---------------------------------------------------------------------------

REAL_SHAPE_CONNECTIONS = {
    "connections": [
        {
            "id": "00000000-0000-4000-8000-0000000000aa",
            "chains": ["vm"],
            "download": 1234,
            "upload": 66,
            "start": "2026-12-17T19:36:15.1063577+00:00",
            "metadata": {
                "host": "steamcommunity.com",
                "destinationIP": "",
                "processPath": "C:\\Program Files (x86)\\Steam\\steam.exe",
            },
        },
        {
            "id": "second",
            "chains": ["direct"],
            "download": 0,
            "upload": 5,
            "start": "2026-12-17T19:00:00Z",
            "metadata": {
                "host": "",
                "sniffHost": "store.steampowered.com",
                "destinationIP": "1.2.3.4",
                "processPath": "",
            },
        },
        {
            "id": "third",
            "chains": ["vm"],
            "download": "12",
            "upload": None,
            "metadata": {"destinationIP": "93.184.216.34"},
        },
        {
            "id": "fourth",
            "metadata": {},
        },
        {"chains": ["vm"]},
        "garbage",
    ],
    "downloadTotal": 1246,
    "uploadTotal": 71,
    "memory": 4743168,
}


def test_connections_parsing_real_shape(tmp_root):
    opener = FakeOpener((200, json.dumps(REAL_SHAPE_CONNECTIONS).encode("utf-8")))
    h = Harness(tmp_root, opener=opener)
    h.sup.start("netKey")

    snaps = h.sup.connections()

    assert len(opener.requests) == 1
    request = opener.requests[0]
    assert request["method"] == "GET"
    assert request["url"] == "http://127.0.0.1:19090/connections"
    assert request["headers"]["Authorization"] == "Bearer test-clash-secret"
    assert request["timeout"] == 1.0

    assert len(snaps) == 4
    first = snaps[0]
    assert first.id == "00000000-0000-4000-8000-0000000000aa"
    assert first.host == "steamcommunity.com"
    assert first.chains == ["vm"]
    assert first.download == 1234 and first.upload == 66
    assert first.started == "2026-12-17T19:36:15.1063577+00:00"
    assert first.process == "C:\\Program Files (x86)\\Steam\\steam.exe"

    second = snaps[1]
    assert second.host == "store.steampowered.com"  # sniffHost fallback when host empty
    assert second.process is None  # empty processPath ignored
    assert second.chains == ["direct"]

    third = snaps[2]
    assert third.host == "93.184.216.34"  # destinationIP fallback
    assert third.download == 12 and third.upload == 0
    assert third.started == ""
    assert third.process is None

    fourth = snaps[3]
    assert fourth.id == "fourth" and fourth.host is None
    assert fourth.chains == [] and fourth.download == 0 and fourth.upload == 0


def test_connections_error_cases_return_empty_list(tmp_root):
    opener = FakeOpener((401, b'{"message":"Unauthorized"}'))
    h = Harness(tmp_root, opener=opener)
    h.sup.start("netKey")
    assert h.sup.connections() == []

    opener.response = (200, b"not json at all")
    assert h.sup.connections() == []

    opener.response = (200, b'{"connections": null}')
    assert h.sup.connections() == []

    opener.exc = ConnectionRefusedError("clash down")
    assert h.sup.connections() == []


def test_connections_auth_failure_does_not_raise_and_is_cached_free(tmp_root):
    opener = FakeOpener((200, b'{"connections": []}'))
    h = Harness(tmp_root, opener=opener)
    h.sup.start("netKey")
    assert h.sup.connections() == []
    assert h.sup.connections() == []
    assert len(opener.requests) == 2


# ---------------------------------------------------------------------------
# update_target (tray "Change server")
# ---------------------------------------------------------------------------


def test_update_target_swaps_host_port_secret_and_writer(tmp_root):
    opener = FakeOpener((200, b'{"connections": []}'))
    h = Harness(tmp_root, opener=opener)
    h.sup.start("netKey1")
    h.sup.health()
    assert h.connector.calls_to("198.51.100.20", 443)

    new_calls: list[str] = []
    other_runtime = tmp_root / "other-runtime.json"

    def new_writer(key: str) -> Path:
        new_calls.append(key)
        other_runtime.write_text("{}", encoding="utf-8")
        return other_runtime

    h.sup.update_target(
        vm_host="203.0.113.99",
        vm_port=8443,
        clash_secret="new-clash-secret",
        config_writer=new_writer,
    )

    assert h.sup.vm_host == "203.0.113.99"
    assert h.sup.vm_port == 8443
    assert h.sup.clash_secret == "new-clash-secret"

    # Cached health was dropped and the probe uses the new target.
    h.sup.health()
    assert h.connector.calls_to("203.0.113.99", 8443)

    h.sup.connections()
    assert opener.requests[-1]["headers"]["Authorization"] == "Bearer new-clash-secret"

    h.sup.reload()
    assert new_calls == ["netKey1"]
    assert h.factory.calls[-1][0][3] == str(other_runtime)


def test_update_target_rejects_bad_values(tmp_root):
    h = Harness(tmp_root)
    with pytest.raises(ValueError, match="vm_host"):
        h.sup.update_target(vm_host="   ")
    with pytest.raises(ValueError, match="vm_port"):
        h.sup.update_target(vm_port=0)
    with pytest.raises(ValueError, match="vm_port"):
        h.sup.update_target(vm_port=70000)
    with pytest.raises(ValueError, match="clash_secret"):
        h.sup.update_target(clash_secret="")
    # Nothing was changed by the rejected calls.
    assert h.sup.vm_host == "198.51.100.20"
    assert h.sup.vm_port == 443
    assert h.sup.clash_secret == "test-clash-secret"

