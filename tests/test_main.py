"""Tests for the application entry point (main.py): wiring + single instance.

No display, no real sing-box process, no real network, no Tk windows.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

import main as agent_main
from core.config import AppPaths, Prefs, save_secrets


class FakeProtector:
    """Reversible in-memory stand-in for DPAPI."""

    def protect(self, data: bytes) -> bytes:
        return b"X" + data[::-1]

    def unprotect(self, blob: bytes) -> bytes:
        assert blob[:1] == b"X"
        return blob[1:][::-1]


def _secret_values() -> dict[str, object]:
    return {
        "ip": "203.0.113.7",
        "port": 443,
        "uuid": "00000000-0000-4000-8000-000000000001",
        "public_key": "A" * 43,
        "short_id": "a1b2c3d4",
        "sni": "www.microsoft.com",
        "flow": "xtls-rprx-vision",
        "utls_fingerprint": "chrome",
    }


def _temp_root() -> Path:
    base = Path(tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="pg-main-", dir=str(base)))


@pytest.fixture
def temp_root():
    root = _temp_root()
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


class FakeMutexApi:
    def __init__(self, handle: int = 100, last_error: int = 0) -> None:
        self.handle = handle
        self.last_error = last_error
        self.created: list[tuple[object, bool, str]] = []
        self.closed: list[int] = []

    def CreateMutexW(self, attrs, initial_owner, name):  # noqa: N802
        self.created.append((attrs, initial_owner, name))
        return self.handle

    def GetLastError(self):  # noqa: N802
        return self.last_error

    def CloseHandle(self, handle):  # noqa: N802
        self.closed.append(handle)
        return True


# ---------------------------------------------------------------------------
# Single instance
# ---------------------------------------------------------------------------


def test_single_instance_acquires_and_releases() -> None:
    api = FakeMutexApi(handle=123, last_error=0)
    guard = agent_main.SingleInstance("Local\\TestMutex", api=api)
    assert guard.acquire() is True
    assert guard.already_running is False
    assert api.created == [(None, False, "Local\\TestMutex")]
    assert api.closed == []

    # Second acquire on the same guard is a no-op while held.
    assert guard.acquire() is True
    assert len(api.created) == 1

    guard.release()
    assert api.closed == [123]
    guard.release()  # idempotent
    assert api.closed == [123]


def test_single_instance_detects_existing_instance() -> None:
    api = FakeMutexApi(handle=456, last_error=agent_main.ERROR_ALREADY_EXISTS)
    guard = agent_main.SingleInstance("Local\\TestMutex", api=api)
    assert guard.acquire() is False
    assert guard.already_running is True
    assert api.closed == [456]
    guard.release()  # nothing held


def test_single_instance_fails_open_when_mutex_api_errors() -> None:
    api = FakeMutexApi(handle=0, last_error=5)
    guard = agent_main.SingleInstance("Local\\TestMutex", api=api)
    assert guard.acquire() is True
    assert guard.already_running is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named mutex")
def test_single_instance_real_mutex_is_exclusive() -> None:
    name = f"Local\\ProxyGatewayTest-{os.getpid()}"
    first = agent_main.SingleInstance(name)
    second = agent_main.SingleInstance(name)
    assert first.acquire() is True
    assert second.acquire() is False
    assert second.already_running is True
    first.release()
    third = agent_main.SingleInstance(name)
    assert third.acquire() is True
    third.release()


# ---------------------------------------------------------------------------
# build_engine wiring
# ---------------------------------------------------------------------------


def test_build_engine_wires_real_components(temp_root) -> None:
    paths = AppPaths(temp_root)
    protector = FakeProtector()
    save_secrets(paths, _secret_values(), protector)

    engine = agent_main.build_engine(paths, protector=protector, prefs=Prefs())

    assert engine.state == "starting"
    assert engine.current_network() is None
    assert paths.networks_dir.is_dir() and paths.rules_dir.is_dir() and paths.logs_dir.is_dir()

    controller = engine._controller
    assert controller.binary == paths.singbox_binary
    assert controller.runtime_config_path == paths.singbox_runtime_json
    assert controller.clash_secret
    assert controller.clash_port == 9090
    assert controller.vm_host == "203.0.113.7"
    assert controller.vm_port == 443
    assert controller.reload_mode == "restart"

    diag = engine.diagnostics()
    assert diag["state"] == "starting"
    assert diag["blocked_count"] == 0
    assert diag["network_key"] is None
    # never leak secret material into diagnostics
    assert controller.clash_secret not in repr(diag)
    assert "00000000-0000-4000-8000-000000000001" not in repr(diag)


def test_build_engine_missing_secrets_raises(temp_root) -> None:
    paths = AppPaths(temp_root)
    with pytest.raises(FileNotFoundError):
        agent_main.build_engine(paths, protector=FakeProtector(), prefs=Prefs())


def test_build_engine_generates_clash_secret_when_absent(temp_root) -> None:
    paths = AppPaths(temp_root)
    protector = FakeProtector()
    save_secrets(paths, _secret_values(), protector)

    engine = agent_main.build_engine(paths, protector=protector, prefs=Prefs())

    assert isinstance(engine._controller.clash_secret, str)
    assert len(engine._controller.clash_secret) == 32


def test_build_engine_exposes_server_settings_and_updates_controller(temp_root) -> None:
    from core.config import load_secrets

    paths = AppPaths(temp_root)
    protector = FakeProtector()
    save_secrets(paths, _secret_values(), protector)
    engine = agent_main.build_engine(paths, protector=protector, prefs=Prefs())
    controller = engine._controller
    old_clash = controller.clash_secret

    current = engine.server_settings()
    assert current["ip"] == "203.0.113.7"
    assert current["port"] == "443"
    assert current["uuid"] == ""
    assert current["public_key"] == ""

    summary = engine.update_server_settings(
        {
            "ip": "198.51.100.42",
            "port": "8443",
            "uuid": "",
            "public_key": "",
            "short_id": "",
            "sni": "www.microsoft.com",
            "flow": "xtls-rprx-vision",
            "utls_fingerprint": "chrome",
        }
    )

    assert summary["ip"] == "198.51.100.42"
    assert summary["port"] == 8443
    assert controller.vm_host == "198.51.100.42"
    assert controller.vm_port == 8443
    assert controller.clash_secret == old_clash
    stored = load_secrets(paths, protector)
    assert stored["ip"] == "198.51.100.42"
    assert stored["port"] == 8443
    assert stored["uuid"] == "00000000-0000-4000-8000-000000000001"
    assert stored["clash_secret"] == old_clash
    # The rebuilt config writer renders the new endpoint.
    rendered_path = controller._config_writer("cafe00000001")
    text = rendered_path.read_text(encoding="utf-8")
    assert "198.51.100.42" in text
    assert "8443" in text


def test_main_missing_secrets_returns_2(temp_root, monkeypatch) -> None:
    api = FakeMutexApi(handle=7, last_error=0)
    guard = agent_main.SingleInstance("Local\\TestMutex", api=api)
    monkeypatch.setattr(agent_main, "SingleInstance", lambda: guard)
    notified: list[Path] = []
    monkeypatch.setattr(agent_main, "_notify_missing_secrets", lambda paths: notified.append(paths.root))

    rc = agent_main.main(["--root", str(temp_root)])

    assert rc == 2
    assert notified == [temp_root]
    assert api.closed == [7]


# ---------------------------------------------------------------------------
# Frozen bundle path resolution
# ---------------------------------------------------------------------------


def test_frozen_binary_resolves_from_meipass(temp_root, monkeypatch) -> None:
    bundled = temp_root / "singbox" / "sing-box.exe"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(b"MZ")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(temp_root), raising=False)
    paths = AppPaths(temp_root / "data", base_config=temp_root / "base.json")
    assert paths.singbox_binary == bundled
    assert paths.wintun_dll == bundled.parent / "wintun.dll"
    assert paths.base_config == temp_root / "base.json"


def test_frozen_binary_falls_back_next_to_exe(temp_root, monkeypatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(temp_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(temp_root / "app" / "proxy-agent.exe"))
    paths = AppPaths(temp_root / "data", base_config=temp_root / "base.json")
    assert paths.singbox_binary == temp_root / "app" / "singbox" / "sing-box.exe"
