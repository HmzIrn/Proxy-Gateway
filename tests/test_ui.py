"""Unit tests for the UI shell: tray controller, icons, dialogs, autostart.

No display, no real pystray icon, no tkinter window, no network, no real
``powershell.exe``/Task Scheduler calls.  Everything external is injected.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import pytest
from PIL import Image, ImageColor

from core.contracts import NetworkId
from tests.fakes import CAMPUS_WIFI, FakeEngine
from ui import autostart, dialogs, tray
from ui.tray import (
    FALLBACK_COLOR,
    STATE_COLORS,
    TrayApp,
    TrayController,
    default_records_dir,
    icon_color,
    make_icon,
    normalise_host,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PS1_PATH = REPO_ROOT / "deploy" / "windows" / "install_task.ps1"


# ---------------------------------------------------------------------------
# Helpers / local engine doubles
# ---------------------------------------------------------------------------


class CountingEngine(FakeEngine):
    """FakeEngine with a configurable blocked count."""

    def __init__(self, count: int = 0, net: NetworkId | None = None) -> None:
        super().__init__()
        self.count = count
        self.net = net

    def blocked_count(self) -> int:
        return self.count


class DiagEngine(CountingEngine):
    def __init__(self) -> None:
        super().__init__(count=3, net=CAMPUS_WIFI)

    def diagnostics(self) -> dict:
        return {"state": self.state, "tunnel": {"ok": True, "rtt_ms": 48}}


class RaisingDiagnosticsEngine(FakeEngine):
    def diagnostics(self) -> dict:
        raise RuntimeError("diagnostics exploded")


class BrokenStateEngine(FakeEngine):
    """Engine whose state read raises; every other call still works."""

    def __init__(self) -> None:
        object.__setattr__(self, "_state_value", "idle")

    @property
    def state(self) -> str:
        raise RuntimeError("state unavailable")

    @state.setter
    def state(self, value: str) -> None:
        object.__setattr__(self, "_state_value", value)


class StubRunner:
    """Stands in for subprocess.run; records argv and kwargs."""

    def __init__(self, returncode: int = 0, raises: BaseException | None = None) -> None:
        self.returncode = returncode
        self.raises = raises
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(argv, self.returncode, "", "")


def make_controller(engine, **kwargs):
    """TrayController wired to record injected callables."""
    records = {"info": [], "open": [], "clipboard": [], "confirm": []}

    def info(title, message):
        records["info"].append((title, message))
        return True

    def open_folder(path):
        records["open"].append(Path(path))

    def clipboard(text):
        records["clipboard"].append(text)

    kwargs.setdefault("info", info)
    kwargs.setdefault("open_folder", open_folder)
    kwargs.setdefault("clipboard", clipboard)
    controller = TrayController(engine, **kwargs)
    return controller, records


# ---------------------------------------------------------------------------
# Icon colours and image generation
# ---------------------------------------------------------------------------

EXPECTED_COLORS = {
    "active": "#2e9e44",
    "idle": "#7a7a7a",
    "learning": "#d99a00",
    "paused": "#2f6fd0",
    "starting": "#c8c8c8",
    "vm-down": "#d33a2c",
    "error": "#8b1a1a",
}


def test_state_colors_cover_every_engine_state() -> None:
    assert STATE_COLORS == EXPECTED_COLORS
    for state, expected in EXPECTED_COLORS.items():
        assert icon_color(state) == expected


def test_icon_color_unknown_state_falls_back_to_idle_grey() -> None:
    assert icon_color("something-new") == FALLBACK_COLOR
    assert icon_color("") == FALLBACK_COLOR
    assert icon_color(None) == FALLBACK_COLOR
    assert icon_color(123) == FALLBACK_COLOR


def test_icon_color_is_case_insensitive_and_trims() -> None:
    assert icon_color("ACTIVE") == EXPECTED_COLORS["active"]
    assert icon_color("  vm-down ") == EXPECTED_COLORS["vm-down"]


@pytest.mark.parametrize("state,expected_hex", list(EXPECTED_COLORS.items()))
def test_make_icon_size_mode_and_fill_color(state: str, expected_hex: str) -> None:
    image = make_icon(state)
    assert isinstance(image, Image.Image)
    assert image.size == (64, 64)
    assert image.mode == "RGBA"
    rgb = ImageColor.getrgb(expected_hex)[:3]
    # (32, 10) is inside the filled circle, above the central glyph.
    assert image.getpixel((32, 10))[:3] == rgb


def test_make_icon_contains_white_glyph_and_transparent_corners() -> None:
    image = make_icon("active")
    px = image.load()
    glyph_pixels = 0
    for y in range(64):
        for x in range(64):
            r, g, b, a = px[x, y]
            if a > 0 and r > 220 and g > 220 and b > 220:
                glyph_pixels += 1
    assert glyph_pixels > 20, "expected a visible white 'G' glyph"
    # The top-left corner lies outside the circle and stays transparent.
    assert px[0, 0][3] == 0


def test_make_icon_unknown_state_uses_fallback_color() -> None:
    image = make_icon("not-a-state")
    assert image.getpixel((32, 10))[:3] == ImageColor.getrgb(FALLBACK_COLOR)[:3]


def test_icons_are_distinct_for_every_state() -> None:
    blobs = {state: make_icon(state).tobytes() for state in EXPECTED_COLORS}
    assert len(set(blobs.values())) == len(EXPECTED_COLORS)


# ---------------------------------------------------------------------------
# Domain normalisation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("store.epicgames.com", "store.epicgames.com"),
        ("STORE.EPICGAMES.COM", "store.epicgames.com"),
        ("  steamcommunity.com  ", "steamcommunity.com"),
        ("store.epicgames.com.", "store.epicgames.com"),
        ("https://store.epicgames.com", "store.epicgames.com"),
        ("https://store.epicgames.com:443/path?q=1#frag", "store.epicgames.com"),
        ("http://Store.EpicGames.com:8443/deep/path", "store.epicgames.com"),
        ("user:pass@store.epicgames.com:8443/x", "store.epicgames.com"),
        ("https://user:pass@store.epicgames.com:443/x", "store.epicgames.com"),
        ("cdn.akamai.example.co.uk/a/b", "cdn.akamai.example.co.uk"),
        ("https://example.com.", "example.com"),
    ],
)
def test_normalise_host_accepts_urls_and_hosts(raw: str, expected: str) -> None:
    assert normalise_host(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "no-dot",
        "1.2.3.4",
        "http://1.2.3.4/x",
        "http://[::1]/",
        "[::1]",
        "https://",
        "bad host.com",
        "http://bad host.com/",
        "https://store.epicgames.com:badport/",
        "https://store.epicgames.com:99999/",
        "-bad.example.com",
        "bad-.example.com",
        "example..com",
        ".example.com",
        "exa_mple.com",
        "example.c",
        "store.epicgames.com/x y",
        "\u4f8b\u5b50.com",
        "https://\u4f8b\u5b50.com/",
        None,
        123,
    ],
)
def test_normalise_host_rejects_invalid_input(raw) -> None:
    assert normalise_host(raw) is None


# ---------------------------------------------------------------------------
# TrayController actions
# ---------------------------------------------------------------------------


def test_force_proxy_normalises_url_and_calls_engine() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(
        engine, prompt=lambda title, message: "https://User:Pw@Store.EpicGames.com:443/store?x=1#top"
    )
    host = controller.on_force_proxy()
    assert host == "store.epicgames.com"
    assert engine.forced == ["store.epicgames.com"]
    assert keeps["info"] == []


def test_never_proxy_normalises_host_and_calls_engine() -> None:
    engine = FakeEngine()
    controller, _ = make_controller(engine, prompt=lambda title, message: "steamcommunity.com.")
    host = controller.on_never_proxy()
    assert host == "steamcommunity.com"
    assert engine.never == ["steamcommunity.com"]


def test_force_proxy_cancel_does_not_touch_engine() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine, prompt=lambda title, message: None)
    assert controller.on_force_proxy() is None
    assert engine.forced == []
    assert keeps["info"] == []


def test_force_proxy_invalid_host_notifies_and_skips_engine() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine, prompt=lambda title, message: "http://bad host/x")
    assert controller.on_force_proxy() is None
    assert engine.forced == []
    assert len(keeps["info"]) == 1
    assert "bad host" in keeps["info"][0][1]


def test_never_proxy_invalid_host_notifies_and_skips_engine() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine, prompt=lambda title, message: "1.2.3.4")
    assert controller.on_never_proxy() is None
    assert engine.never == []
    assert len(keeps["info"]) == 1


def test_force_proxy_rejects_non_ascii_idn() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine, prompt=lambda title, message: "\u4f8b\u5b50.\u6d4b\u8bd5")
    assert controller.on_force_proxy() is None
    assert engine.forced == []
    assert len(keeps["info"]) == 1


def test_prompt_exception_is_swallowed() -> None:
    engine = FakeEngine()

    def boom(title, message):
        raise RuntimeError("dialog exploded")

    controller, _ = make_controller(engine, prompt=boom)
    assert controller.on_force_proxy() is None
    assert engine.forced == []


def test_pause_resume_toggles_based_on_state() -> None:
    engine = FakeEngine()
    controller, _ = make_controller(engine)
    assert engine.state == "idle"

    assert controller.on_pause_resume() == "paused"
    assert engine.state == "paused"

    assert controller.on_pause_resume() == "idle"
    assert engine.state == "idle"


def test_pause_resume_pauses_active_engine() -> None:
    engine = FakeEngine()
    engine.state = "active"
    controller, _ = make_controller(engine)
    controller.on_pause_resume()
    assert engine.state == "paused"


def test_reload_rules_delegates_to_engine() -> None:
    engine = FakeEngine()
    controller, _ = make_controller(engine)
    controller.on_reload_rules()
    assert engine.rules_reloaded == 1


def test_restart_tunnel_without_confirm_delegates() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine)
    assert controller.on_restart_tunnel() is True
    assert engine.restarts == 1
    assert keeps["confirm"] == []


def test_restart_tunnel_respects_confirm() -> None:
    engine = FakeEngine()
    confirmed = {"value": False}
    controller, _ = make_controller(engine, confirm=lambda title, message: confirmed["value"])

    assert controller.on_restart_tunnel() is None
    assert engine.restarts == 0

    confirmed["value"] = True
    assert controller.on_restart_tunnel() is True
    assert engine.restarts == 1


def test_restart_tunnel_confirm_exception_aborts() -> None:
    engine = FakeEngine()

    def boom(title, message):
        raise RuntimeError("confirm exploded")

    controller, _ = make_controller(engine, confirm=boom)
    assert controller.on_restart_tunnel() is None
    assert engine.restarts == 0


def test_open_records_creates_folder_and_calls_injected_opener() -> None:
    with tempfile.TemporaryDirectory() as base:
        target = Path(base) / "nested" / "ProxyGateway"
        engine = FakeEngine()
        controller, keeps = make_controller(engine, records_dir=target)
        result = controller.on_open_records()
        assert result == target
        assert target.is_dir()
        assert keeps["open"] == [target]


def test_open_records_swallows_opener_errors() -> None:
    with tempfile.TemporaryDirectory() as base:
        target = Path(base) / "ProxyGateway"

        def broken(path):
            raise OSError("no shell")

        engine = FakeEngine()
        controller, _ = make_controller(engine, records_dir=target, open_folder=broken)
        assert controller.on_open_records() == target


def test_default_records_dir_uses_localappdata(monkeypatch) -> None:
    base = tempfile.mkdtemp(prefix="pg-ui-")
    try:
        monkeypatch.setenv("LOCALAPPDATA", base)
        assert default_records_dir() == Path(base) / "ProxyGateway"
        monkeypatch.delenv("LOCALAPPDATA", raising=False)
        assert default_records_dir() == Path.home() / "AppData" / "Local" / "ProxyGateway"
    finally:
        import shutil

        shutil.rmtree(base, ignore_errors=True)


def test_controller_default_records_dir_reads_env(monkeypatch) -> None:
    base = tempfile.mkdtemp(prefix="pg-ui-env-")
    try:
        monkeypatch.setenv("LOCALAPPDATA", base)
        engine = FakeEngine()
        controller, keeps = make_controller(engine)
        assert controller.records_dir == Path(base) / "ProxyGateway"
        controller.on_open_records()
        assert keeps["open"] == [Path(base) / "ProxyGateway"]
        assert Path(base, "ProxyGateway").is_dir()
    finally:
        import shutil

        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# Status text, tooltip, diagnostics
# ---------------------------------------------------------------------------


def test_status_text_shows_state_network_and_blocked_count() -> None:
    engine = CountingEngine(count=5, net=CAMPUS_WIFI)
    engine.state = "active"
    controller, _ = make_controller(engine)
    assert controller.status_text() == "active - Campus-WiFi - 5 blocked"
    assert controller.title() == "Proxy Gateway - active - Campus-WiFi - 5 blocked"
    assert len(controller.title()) < 128


def test_status_text_without_network() -> None:
    engine = FakeEngine()
    controller, _ = make_controller(engine)
    assert controller.status_text() == "idle - no network - 0 blocked"


def test_status_text_ethernet_network_without_ssid() -> None:
    net = NetworkId(
        key="eth000000001",
        kind="ethernet",
        ssid=None,
        bssid=None,
        gateway_mac="02:aa:bb:cc:dd:01",
        subnet="10.20.0.0/22",
        dns=("10.20.0.53",),
    )
    engine = CountingEngine(count=2, net=net)
    controller, _ = make_controller(engine)
    assert controller.status_text() == "idle - ethernet - 2 blocked"


def test_status_text_survives_engine_state_error() -> None:
    engine = BrokenStateEngine()
    controller, _ = make_controller(engine)
    text = controller.status_text()
    assert text.startswith("error - ")
    assert text.endswith("0 blocked")
    image = controller.icon_for_state()
    assert image.size == (64, 64)
    assert image.getpixel((32, 10))[:3] == ImageColor.getrgb(EXPECTED_COLORS["error"])[:3]


def test_icon_for_state_reflects_engine_state() -> None:
    engine = FakeEngine()
    engine.state = "learning"
    controller, _ = make_controller(engine)
    image = controller.icon_for_state()
    assert image.getpixel((32, 10))[:3] == ImageColor.getrgb(EXPECTED_COLORS["learning"])[:3]


def test_blocked_count_error_defaults_to_zero() -> None:
    class BrokenCountEngine(FakeEngine):
        def blocked_count(self) -> int:
            raise RuntimeError("count exploded")

    controller, _ = make_controller(BrokenCountEngine())
    assert controller.status_text().endswith("- 0 blocked")


def test_current_network_error_defaults_to_no_network() -> None:
    class BrokenNetEngine(FakeEngine):
        def current_network(self):
            raise RuntimeError("net exploded")

    controller, _ = make_controller(BrokenNetEngine())
    assert "- no network -" in controller.status_text()


def test_copy_diagnostics_includes_status_and_engine_diagnostics() -> None:
    engine = DiagEngine()
    engine.state = "active"
    controller, keeps = make_controller(engine)
    text = controller.on_copy_diagnostics()
    assert controller.status_text() in text
    assert "Proxy Gateway diagnostics" in text
    assert '"ok": true' in text
    assert '"rtt_ms": 48' in text
    assert keeps["clipboard"] == [text]
    # JSON payload is valid after the header lines.
    body = text.split("\n\n", 1)[1]
    assert json.loads(body)["state"] == "active"


def test_copy_diagnostics_without_diagnostics_method() -> None:
    engine = FakeEngine()
    controller, keeps = make_controller(engine)
    text = controller.on_copy_diagnostics()
    assert controller.status_text() in text
    assert "{" not in text
    assert keeps["clipboard"] == [text]


def test_copy_diagnostics_swallows_diagnostics_errors() -> None:
    engine = RaisingDiagnosticsEngine()
    controller, keeps = make_controller(engine)
    text = controller.on_copy_diagnostics()
    assert controller.status_text() in text
    assert keeps["clipboard"] == [text]


def test_copy_diagnostics_swallows_clipboard_errors() -> None:
    engine = FakeEngine()

    def broken_clipboard(text):
        raise RuntimeError("clipboard locked")

    controller, _ = make_controller(engine, clipboard=broken_clipboard)
    text = controller.on_copy_diagnostics()
    assert controller.status_text() in text


# ---------------------------------------------------------------------------
# TrayApp refresh / stop (no pystray icon instance is created)
# ---------------------------------------------------------------------------


class DummyIcon:
    def __init__(self) -> None:
        self.icon = None
        self.title = None
        self.menu_updates = 0
        self.stopped = 0

    def update_menu(self) -> None:
        self.menu_updates += 1

    def stop(self) -> None:
        self.stopped += 1


def test_tray_refresh_once_updates_icon_title_and_menu() -> None:
    engine = CountingEngine(count=4, net=CAMPUS_WIFI)
    engine.state = "active"
    app = TrayApp(engine)
    dummy = DummyIcon()
    app._icon = dummy

    app.refresh_once()

    assert isinstance(dummy.icon, Image.Image)
    assert dummy.icon.size == (64, 64)
    assert dummy.title == "Proxy Gateway - active - Campus-WiFi - 4 blocked"
    assert dummy.menu_updates == 1

    engine.state = "paused"
    app.refresh_once()
    assert dummy.icon.getpixel((32, 10))[:3] == ImageColor.getrgb(EXPECTED_COLORS["paused"])[:3]
    assert "paused" in dummy.title
    assert dummy.menu_updates == 2


def test_tray_refresh_once_is_noop_without_icon() -> None:
    app = TrayApp(FakeEngine())
    app.refresh_once()  # must not raise


def test_tray_refresh_never_raises_on_poll_error() -> None:
    app = TrayApp(BrokenStateEngine())
    dummy = DummyIcon()
    app._icon = dummy

    app.refresh_once()

    assert "error" in dummy.title
    assert dummy.icon is not None


def test_tray_refresh_never_raises_when_icon_update_fails() -> None:
    class FailingIcon(DummyIcon):
        def update_menu(self) -> None:
            raise RuntimeError("ui gone")

    app = TrayApp(FakeEngine())
    app._icon = FailingIcon()
    app.refresh_once()  # must not raise


def test_tray_stop_safe_without_run_and_idempotent() -> None:
    app = TrayApp(FakeEngine())
    app.stop()
    app.stop()
    assert app._stopping.is_set()


def test_tray_stop_stops_icon_and_joins_refresh_thread() -> None:
    app = TrayApp(FakeEngine())
    dummy = DummyIcon()
    app._icon = dummy
    app.stop()
    assert dummy.stopped == 1


def test_tray_controller_defaults_wired_to_dialogs_functions() -> None:
    app = TrayApp(FakeEngine())
    assert app.controller.engine is app.engine
    assert app.controller._prompt is dialogs.ask_domain
    assert app.controller._confirm is dialogs.confirm
    assert app.controller._info is dialogs.info


def test_tray_menu_structure_uses_controller_state() -> None:
    pytest.importorskip("pystray")
    engine = CountingEngine(count=5, net=CAMPUS_WIFI)
    engine.state = "active"
    controller, _ = make_controller(
        engine,
        prompt=lambda title, message: None,
        confirm=lambda title, message: False,
    )
    app = TrayApp(engine, controller=controller)

    menu = app._build_menu()
    items = list(menu.items)

    texts = [item.text for item in items if item.text]
    assert "active - Campus-WiFi - 5 blocked" in texts
    assert "Pause" in texts
    assert "Force-proxy domain\u2026" in texts
    assert "Never proxy domain\u2026" in texts
    assert "Change server\u2026" in texts
    assert "Open records folder" in texts
    assert "Reload rules" in texts
    assert "Restart tunnel" in texts
    assert "Copy diagnostics" in texts
    assert "Exit" in texts

    status_item = items[0]
    assert status_item.enabled is False
    pause_item = next(i for i in items if i.text in ("Pause", "Resume"))
    assert pause_item.default is True

    engine.state = "paused"
    assert pause_item.text == "Resume"
    assert items[0].text == "paused - Campus-WiFi - 5 blocked"


def test_tray_menu_actions_are_guarded_and_call_controller() -> None:
    pytest.importorskip("pystray")
    engine = FakeEngine()
    app = TrayApp(engine)
    dummy = DummyIcon()
    app._icon = dummy
    menu = app._build_menu()
    items = list(menu.items)
    reload_item = next(i for i in items if i.text == "Reload rules")
    reload_item(dummy)
    assert engine.rules_reloaded == 1
    assert dummy.menu_updates == 1


# ---------------------------------------------------------------------------
# Dialogs: lazy tkinter, guarded errors
# ---------------------------------------------------------------------------


def test_dialogs_module_does_not_import_tkinter_at_import_time() -> None:
    assert "tkinter" not in vars(dialogs)
    assert "tkinter" not in vars(tray)


def test_dialogs_return_cancel_values_when_tk_fails(monkeypatch) -> None:
    def boom():
        raise RuntimeError("no display")

    monkeypatch.setattr(dialogs, "_new_root", boom)
    assert dialogs.ask_domain("Title", "Domain:") is None
    assert dialogs.ask_server_settings({"ip": "203.0.113.7"}) is None
    assert dialogs.confirm("Title", "Sure?") is False
    assert dialogs.info("Title", "Message") is False


# ---------------------------------------------------------------------------
# TrayController: change target server
# ---------------------------------------------------------------------------


class ServerEngine(FakeEngine):
    """FakeEngine that supports server settings edits."""

    def __init__(self, *, raise_on_apply: Exception | None = None) -> None:
        super().__init__()
        self.current = {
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
        self.raise_on_apply = raise_on_apply

    def server_settings(self) -> dict:
        return dict(self.current)

    def update_server_settings(self, values: dict) -> dict:
        if self.raise_on_apply is not None:
            raise self.raise_on_apply
        self.applied.append(dict(values))
        return {"ip": values["ip"], "port": values["port"]}


def valid_server_input(**overrides) -> dict:
    values = {
        "ip": "198.51.100.42",
        "port": "8443",
        "uuid": "",
        "public_key": "",
        "short_id": "",
        "sni": "www.cloudflare.com",
        "flow": "xtls-rprx-vision",
        "utls_fingerprint": "chrome",
    }
    values.update(overrides)
    return values


def test_tray_controller_defaults_wired_to_dialogs_functions_checks_ask_server() -> None:
    app = TrayApp(FakeEngine())
    assert app.controller._ask_server is dialogs.ask_server_settings


def test_change_server_passes_current_values_and_applies() -> None:
    engine = ServerEngine()
    seen_initial: list[dict] = []

    def ask_server(initial):
        seen_initial.append(dict(initial))
        return valid_server_input()

    controller, records = make_controller(engine, ask_server=ask_server)
    summary = controller.on_change_server()

    assert seen_initial == [engine.current]
    assert len(engine.applied) == 1
    applied = engine.applied[0]
    assert applied["ip"] == "198.51.100.42"
    assert applied["port"] == 8443
    assert applied["security"] == "reality"
    assert summary == {"ip": "198.51.100.42", "port": 8443}
    assert records["info"]
    assert "198.51.100.42:8443" in records["info"][0][1]


def test_change_server_cancel_does_not_apply() -> None:
    engine = ServerEngine()
    controller, records = make_controller(engine, ask_server=lambda initial: None)
    assert controller.on_change_server() is None
    assert engine.applied == []
    assert records["info"] == []


def test_change_server_invalid_input_notifies_and_skips_engine() -> None:
    engine = ServerEngine()
    controller, records = make_controller(
        engine, ask_server=lambda initial: valid_server_input(port="99999")
    )
    assert controller.on_change_server() is None
    assert engine.applied == []
    assert "Port must be between" in records["info"][0][1]


def test_change_server_requires_engine_support() -> None:
    controller, records = make_controller(
        FakeEngine(), ask_server=lambda initial: valid_server_input()
    )
    assert controller.on_change_server() is None
    assert "cannot change the target server" in records["info"][0][1]


def test_change_server_apply_value_error_notifies() -> None:
    engine = ServerEngine(raise_on_apply=ValueError("secrets file could not be read"))
    controller, records = make_controller(
        engine, ask_server=lambda initial: valid_server_input()
    )
    assert controller.on_change_server() is None
    assert "secrets file could not be read" in records["info"][0][1]


def test_change_server_dialog_exception_is_swallowed() -> None:
    def boom(initial):
        raise RuntimeError("tk exploded")

    controller, records = make_controller(ServerEngine(), ask_server=boom)
    assert controller.on_change_server() is None
    assert records["info"] == []


def test_current_server_without_engine_support_returns_empty() -> None:
    controller, _ = make_controller(FakeEngine())
    assert controller.current_server() == {}


def test_change_server_menu_item_is_wired() -> None:
    pytest.importorskip("pystray")
    engine = ServerEngine()
    controller, _ = make_controller(
        engine, ask_server=lambda initial: valid_server_input()
    )
    app = TrayApp(engine, controller=controller)
    menu = app._build_menu()
    item = next(i for i in menu.items if i.text == "Change server\u2026")
    item(None)
    assert len(engine.applied) == 1


# ---------------------------------------------------------------------------
# Autostart helpers
# ---------------------------------------------------------------------------

EXE = Path(r"C:\Program Files\Proxy Gateway\proxy-agent.exe")


def test_task_name_constant() -> None:
    assert autostart.TASK_NAME == "ProxyGateway"


def test_build_task_script_paths_with_spaces_and_all_settings() -> None:
    script = autostart.build_task_script(EXE, "--minimised --loglevel info", user=r"DOM\alice")
    assert "-Execute 'C:\\Program Files\\Proxy Gateway\\proxy-agent.exe'" in script
    assert "-Argument '--minimised --loglevel info'" in script
    assert "-WorkingDirectory 'C:\\Program Files\\Proxy Gateway'" in script
    assert "-AtLogOn -User 'DOM\\alice'" in script
    assert "-UserId 'DOM\\alice' -LogonType Interactive -RunLevel Highest" in script
    assert "-RestartCount 3" in script
    assert "-RestartInterval (New-TimeSpan -Minutes 1)" in script
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in script
    assert "-MultipleInstances IgnoreNew" in script
    assert "Register-ScheduledTask -TaskName 'ProxyGateway'" in script
    assert script.rstrip().endswith("-Force")


def test_build_task_script_empty_args_and_default_user(monkeypatch) -> None:
    monkeypatch.setenv("USERDOMAIN", "LAB")
    monkeypatch.setenv("USERNAME", "bob")
    script = autostart.build_task_script(EXE)
    # New-ScheduledTaskAction rejects an empty -Argument, so it must be omitted.
    assert "-Argument" not in script
    assert (
        "$action = New-ScheduledTaskAction -Execute 'C:\\Program Files\\Proxy Gateway\\proxy-agent.exe' "
        "-WorkingDirectory 'C:\\Program Files\\Proxy Gateway'" in script
    )
    assert "-AtLogOn -User 'LAB\\bob'" in script
    assert "-UserId 'LAB\\bob'" in script


def test_build_task_script_escapes_single_quotes() -> None:
    exe = Path(r"C:\Temp\Bob's App\proxy-agent.exe")
    script = autostart.build_task_script(exe, "a'b", user="O'Brien")
    assert "-Execute 'C:\\Temp\\Bob''s App\\proxy-agent.exe'" in script
    assert "-Argument 'a''b'" in script
    assert "-UserId 'O''Brien'" in script


def test_build_task_command_is_full_powershell_line() -> None:
    command = autostart.build_task_command(EXE, "--x", user=r"DOM\alice")
    assert isinstance(command, str)
    assert command.startswith("powershell.exe ")
    assert "-NoProfile" in command
    assert "-NonInteractive" in command
    assert "-ExecutionPolicy Bypass" in command
    assert "-Command \"" in command
    assert "Register-ScheduledTask -TaskName 'ProxyGateway'" in command
    assert "C:\\Program Files\\Proxy Gateway\\proxy-agent.exe" in command


def test_build_task_argv_matches_script() -> None:
    argv = autostart.build_task_argv(EXE, "--x", user=r"DOM\alice")
    assert argv[0] == "powershell.exe"
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    assert argv[-1] == autostart.build_task_script(EXE, "--x", user=r"DOM\alice")
    assert all(isinstance(part, str) for part in argv)


def test_build_uninstall_script_is_idempotent_and_uses_task_name() -> None:
    script = autostart.build_uninstall_script()
    assert "Get-ScheduledTask -TaskName 'ProxyGateway'" in script
    assert "Unregister-ScheduledTask" in script
    assert script.rstrip().endswith("exit 0")
    assert autostart.build_uninstall_command().startswith("powershell.exe ")


def test_install_autostart_calls_runner_with_expected_argv_and_kwargs() -> None:
    runner = StubRunner(returncode=0)
    result = autostart.install_autostart(EXE, "--minimised", runner=runner, user=r"DOM\alice")
    assert result.returncode == 0
    assert len(runner.calls) == 1
    argv, kwargs = runner.calls[0]
    assert argv == autostart.build_task_argv(EXE, "--minimised", user=r"DOM\alice")
    assert kwargs == {"capture_output": True, "text": True, "check": False}
    assert "Register-ScheduledTask" in argv[-1]


def test_uninstall_autostart_calls_runner_with_uninstall_argv() -> None:
    runner = StubRunner(returncode=0)
    result = autostart.uninstall_autostart(runner=runner)
    assert result.returncode == 0
    assert len(runner.calls) == 1
    argv, kwargs = runner.calls[0]
    assert argv == autostart.build_uninstall_argv()
    assert "Unregister-ScheduledTask" in argv[-1]
    assert kwargs == {"capture_output": True, "text": True, "check": False}


def test_is_installed_true_when_runner_exits_zero() -> None:
    runner = StubRunner(returncode=0)
    assert autostart.is_installed(runner=runner) is True
    argv, kwargs = runner.calls[0]
    assert "Get-ScheduledTask -TaskName 'ProxyGateway'" in argv[-1]
    assert kwargs["capture_output"] is True


def test_is_installed_false_when_runner_exits_nonzero() -> None:
    runner = StubRunner(returncode=1)
    assert autostart.is_installed(runner=runner) is False


def test_is_installed_false_when_runner_raises() -> None:
    runner = StubRunner(raises=OSError("powershell missing"))
    assert autostart.is_installed(runner=runner) is False


# ---------------------------------------------------------------------------
# deploy/windows/install_task.ps1
# ---------------------------------------------------------------------------


def test_install_task_ps1_exists_and_is_ascii() -> None:
    assert PS1_PATH.is_file()
    raw = PS1_PATH.read_bytes()
    text = raw.decode("ascii")  # raises if any non-ASCII byte sneaks in
    assert len(text) > 500


def test_install_task_ps1_contents() -> None:
    text = PS1_PATH.read_text(encoding="ascii")
    for needle in [
        "ProxyGateway",
        "SupportsShouldProcess",
        "Uninstall",
        "WhatIf",
        "New-ScheduledTaskAction",
        "IsNullOrEmpty($Arguments)",
        "New-ScheduledTaskAction @actionParams",
        "New-ScheduledTaskTrigger",
        "-AtLogOn",
        "New-ScheduledTaskSettingsSet",
        "-RestartCount",
        "-RestartInterval",
        "-ExecutionTimeLimit ([TimeSpan]::Zero)",
        "-MultipleInstances IgnoreNew",
        "New-ScheduledTaskPrincipal",
        "-RunLevel Highest",
        "Register-ScheduledTask",
        "-Force",
        "Unregister-ScheduledTask",
        "elevated",
    ]:
        assert needle in text, f"missing {needle!r} in install_task.ps1"
    # An empty -Argument breaks New-ScheduledTaskAction's ValidateNotNullOrEmpty.
    assert "-Argument $Arguments" not in text
