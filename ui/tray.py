"""System-tray UI for Proxy Gateway.

The tray talks to the agent **only** through the frozen ``core.contracts.Engine``
protocol, so it can be driven by ``tests.fakes.FakeEngine`` without a display.

Structure
---------
``TrayController``
    Pure action logic: pause/resume, force/never proxy, open records, reload,
    restart, diagnostics. No pystray, no tkinter, no display. Tests exercise
    this class directly with injected ``prompt``/``confirm``/``open_folder``/
    ``clipboard`` callables.

``TrayApp``
    Thin pystray shell: builds the menu, owns the ``pystray.Icon`` and a daemon
    refresh thread that re-renders the icon and tooltip once per second.

``make_icon(state)`` / ``icon_color(state)``
    Programmatically generated 64x64 RGBA icons (no asset files).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from core.config import validate_server_settings
from core.contracts import Engine

__all__ = [
    "STATE_COLORS",
    "FALLBACK_COLOR",
    "ICON_SIZE",
    "TrayController",
    "TrayApp",
    "default_records_dir",
    "icon_color",
    "make_icon",
    "normalise_host",
]

_log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Icon colours
# ---------------------------------------------------------------------------

ICON_SIZE = 64
FALLBACK_COLOR = "#7a7a7a"  # idle grey

#: EngineState -> circle colour.
STATE_COLORS: dict[str, str] = {
    "active": "#2e9e44",     # green
    "idle": "#7a7a7a",       # grey
    "learning": "#d99a00",   # amber
    "paused": "#2f6fd0",     # blue
    "starting": "#c8c8c8",   # light grey
    "vm-down": "#d33a2c",    # red
    "error": "#8b1a1a",      # dark red
}

# ---------------------------------------------------------------------------
# Host normalisation
# ---------------------------------------------------------------------------

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalise_state(state: object) -> str:
    if isinstance(state, str):
        return state.strip().lower()
    return ""


def icon_color(state: object) -> str:
    """Return the hex colour for an engine state (unknown states are grey)."""
    return STATE_COLORS.get(_normalise_state(state), FALLBACK_COLOR)


def _shade(hex_color: str, factor: float = 0.55) -> tuple[int, int, int, int]:
    from PIL import ImageColor

    r, g, b = ImageColor.getrgb(hex_color)[:3]
    return (int(r * factor), int(g * factor), int(b * factor), 255)


def _glyph_font():
    from PIL import ImageFont

    try:
        return ImageFont.load_default(size=34)
    except TypeError:  # Pillow < 10.1 has no size argument
        return ImageFont.load_default()


def make_icon(state: object):
    """Render a 64x64 RGBA tray icon for ``state``.

    A filled circle in the state colour with a darker rim and a white ``G``
    glyph. Generated at runtime; no image files are shipped.
    """
    from PIL import Image, ImageDraw

    color = icon_color(state)
    size = ICON_SIZE
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.ellipse((1, 1, size - 2, size - 2), fill=color, outline=_shade(color), width=3)

    text = "G"
    font = _glyph_font()
    bbox = draw.textbbox((0, 0), text, font=font)
    width = bbox[2] - bbox[0]
    height = bbox[3] - bbox[1]
    x = (size - width) / 2 - bbox[0]
    y = (size - height) / 2 - bbox[1]
    draw.text((x, y), text, font=font, fill=(255, 255, 255, 235))
    return image


# ---------------------------------------------------------------------------
# Records folder / clipboard defaults
# ---------------------------------------------------------------------------

def default_records_dir() -> Path:
    """``%LOCALAPPDATA%\\ProxyGateway`` with a home-directory fallback.

    Deliberately does not import ``core.config`` (owned by another lane).
    """
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "ProxyGateway"
    return Path.home() / "AppData" / "Local" / "ProxyGateway"


def _default_open_folder(path: Path) -> None:
    starter = getattr(os, "startfile", None)
    if starter is None:  # non-Windows dev host
        raise OSError("os.startfile is only available on Windows")
    starter(str(path))


def _default_clipboard(text: str) -> None:
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()
    try:
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
    finally:
        root.destroy()


# ---------------------------------------------------------------------------
# Testable controller
# ---------------------------------------------------------------------------

FORCE_PROXY_TITLE = "Force proxy domain"
FORCE_PROXY_MESSAGE = "Send this domain through the tunnel (host or URL):"
NEVER_PROXY_TITLE = "Never proxy domain"
NEVER_PROXY_MESSAGE = "Keep this domain on the direct path (host or URL):"


class TrayController:
    """All tray actions, free of pystray/tkinter so tests can drive them.

    Injected callables (all optional; defaults are the tkinter/OS helpers):

    ``prompt(title, message) -> str | None``
    ``confirm(title, message) -> bool``
    ``info(title, message) -> object``
    ``open_folder(path: Path) -> object``
    ``clipboard(text: str) -> object``
    """

    def __init__(
        self,
        engine: Engine,
        *,
        prompt=None,
        confirm=None,
        open_folder=None,
        clipboard=None,
        records_dir: Path | None = None,
        info=None,
        ask_server=None,
    ) -> None:
        self.engine = engine
        self._prompt = prompt
        self._confirm = confirm
        self._open_folder = open_folder
        self._clipboard = clipboard
        self._info = info
        self._ask_server = ask_server
        self.records_dir = Path(records_dir) if records_dir is not None else default_records_dir()

    # -- state helpers (never raise) ---------------------------------------

    @property
    def state(self) -> str:
        try:
            state = getattr(self.engine, "state", "error")
        except Exception:  # pragma: no cover - defensive
            _log.debug("engine.state raised", exc_info=True)
            return "error"
        return _normalise_state(state) or "error"

    def _network(self):
        try:
            return self.engine.current_network()
        except Exception:
            _log.debug("engine.current_network raised", exc_info=True)
            return None

    def _blocked_count(self) -> int:
        try:
            return int(self.engine.blocked_count())
        except Exception:
            _log.debug("engine.blocked_count raised", exc_info=True)
            return 0

    def network_label(self) -> str:
        net = self._network()
        if net is None:
            return "no network"
        for attr in ("ssid", "kind", "key"):
            value = getattr(net, attr, None)
            if value:
                return str(value)
        return "unknown network"

    def status_text(self) -> str:
        """One-line status for the disabled menu entry: state - network - count."""
        return f"{self.state} - {self.network_label()} - {self._blocked_count()} blocked"

    def title(self) -> str:
        """Tooltip text (kept under the Windows 127-char tooltip limit)."""
        text = f"Proxy Gateway - {self.status_text()}"
        return text[:120]

    def icon_for_state(self):
        return make_icon(self.state)

    # -- actions -----------------------------------------------------------

    def on_pause_resume(self) -> str:
        if self.state == "paused":
            self.engine.resume()
        else:
            self.engine.pause()
        return self.state

    def _notify(self, message: str) -> None:
        if self._info is None:
            return
        try:
            self._info("Proxy Gateway", message)
        except Exception:
            _log.debug("info dialog failed", exc_info=True)

    def _ask_host(self, title: str, message: str) -> str | None:
        try:
            if self._prompt is not None:
                raw = self._prompt(title, message)
            else:
                from ui import dialogs

                raw = dialogs.ask_domain(title, message)
        except Exception:
            _log.debug("prompt failed", exc_info=True)
            return None
        if raw is None:
            return None
        host = normalise_host(raw)
        if host is None:
            self._notify(f"Not a valid hostname: {raw!r}\n\nEnter a host or URL such as store.epicgames.com.")
            return None
        return host

    def on_force_proxy(self) -> str | None:
        host = self._ask_host(FORCE_PROXY_TITLE, FORCE_PROXY_MESSAGE)
        if host is None:
            return None
        self.engine.force_proxy(host)
        return host

    def on_never_proxy(self) -> str | None:
        host = self._ask_host(NEVER_PROXY_TITLE, NEVER_PROXY_MESSAGE)
        if host is None:
            return None
        self.engine.never_proxy(host)
        return host

    # -- target server -----------------------------------------------------

    def current_server(self) -> dict:
        """Non-secret server values from the engine (empty when unavailable)."""

        getter = getattr(self.engine, "server_settings", None)
        if not callable(getter):
            return {}
        try:
            values = getter()
        except Exception:
            _log.debug("engine.server_settings raised", exc_info=True)
            return {}
        return dict(values) if isinstance(values, Mapping) else {}

    def on_change_server(self) -> dict | None:
        """Edit the target VM, persist it via the engine, restart the tunnel."""

        initial = self.current_server()
        asker = self._ask_server
        try:
            if asker is not None:
                raw = asker(initial)
            else:
                from ui import dialogs

                raw = dialogs.ask_server_settings(initial)
        except Exception:
            _log.debug("server dialog failed", exc_info=True)
            return None
        if not isinstance(raw, Mapping):
            return None

        try:
            values = validate_server_settings(raw, allow_blank_secrets=True)
        except ValueError as exc:
            self._notify(f"Server settings not applied:\n\n{exc}")
            return None

        apply_fn = getattr(self.engine, "update_server_settings", None)
        if not callable(apply_fn):
            self._notify(
                "This build cannot change the target server from the tray.\n\n"
                "Re-import credentials.txt instead."
            )
            return None
        try:
            summary = apply_fn(values)
        except ValueError as exc:
            self._notify(f"Server settings not applied:\n\n{exc}")
            return None
        except Exception as exc:  # pragma: no cover - defensive
            _log.debug("update_server_settings raised", exc_info=True)
            self._notify(f"Server settings not applied:\n\n{exc}")
            return None

        label = f"{values['ip']}:{values['port']}"
        self._notify(
            f"Target server changed to {label}.\n\n"
            "The tunnel restarts now; active connections will briefly drop."
        )
        return dict(summary) if isinstance(summary, Mapping) else values

    def on_open_records(self) -> Path:
        path = self.records_dir
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            _log.debug("could not create records dir %s", path, exc_info=True)
        opener = self._open_folder or _default_open_folder
        try:
            opener(path)
        except Exception:
            _log.debug("open records folder failed", exc_info=True)
        return path

    def on_reload_rules(self) -> None:
        self.engine.reload_rules()

    def on_restart_tunnel(self) -> bool | None:
        if self._confirm is not None:
            try:
                ok = self._confirm(
                    "Restart tunnel",
                    "Restart the tunnel now? Active connections will briefly drop.",
                )
            except Exception:
                _log.debug("confirm failed", exc_info=True)
                ok = False
            if not ok:
                return None
        self.engine.restart_tunnel()
        return True

    def diagnostics_text(self) -> str:
        lines = ["Proxy Gateway diagnostics", self.status_text()]
        diag_fn = getattr(self.engine, "diagnostics", None)
        if callable(diag_fn):
            try:
                diag = diag_fn()
            except Exception:
                _log.debug("engine.diagnostics raised", exc_info=True)
                diag = None
            if isinstance(diag, dict) and diag:
                try:
                    body = json.dumps(diag, indent=2, sort_keys=True, default=str)
                except Exception:
                    body = repr(diag)
                lines.extend(["", body])
        return "\n".join(lines)

    def on_copy_diagnostics(self) -> str:
        text = self.diagnostics_text()
        copier = self._clipboard or _default_clipboard
        try:
            copier(text)
        except Exception:
            _log.debug("clipboard copy failed", exc_info=True)
        return text


# ---------------------------------------------------------------------------
# Host normalisation (module level so tests need no controller)
# ---------------------------------------------------------------------------

def normalise_host(raw: object) -> str | None:
    """Normalise user input to a bare lowercase hostname, or ``None``.

    Accepts a full URL (``https://user:pass@Store.EpicGames.com:443/path?q#f``)
    or a bare host (``store.epicgames.com.``).  Strips scheme, userinfo, port,
    path, query, fragment and a trailing dot.

    Rejects: empty/whitespace, anything with embedded whitespace, non-ASCII,
    IP literals (v4 and v6), single-label names (``localhost``), invalid DNS
    labels, and malformed ports.
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if any(ch.isspace() for ch in text):
        return None
    try:
        text.encode("ascii")
    except UnicodeEncodeError:
        return None

    try:
        parts = urlsplit(text) if "://" in text else urlsplit("//" + text)
        host = parts.hostname
        parts.port  # raises ValueError for a malformed port
    except ValueError:
        return None
    if not host:
        return None

    host = host.rstrip(".").lower()
    if not host or len(host) > 253:
        return None

    try:
        ipaddress.ip_address(host)
        return None  # IP literals are not domain names
    except ValueError:
        pass

    labels = host.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            return None
    # A real TLD is alphabetic and at least two characters.
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        return None
    return host


# ---------------------------------------------------------------------------
# pystray shell
# ---------------------------------------------------------------------------

class TrayApp:
    """Owns the pystray icon and the 1 Hz refresh thread.

    ``run()`` blocks on the pystray event loop (main thread). ``stop()`` is
    safe to call from any thread and is idempotent.
    """

    ICON_NAME = "proxy-gateway"
    TITLE = "Proxy Gateway"

    def __init__(
        self,
        engine: Engine,
        *,
        controller: TrayController | None = None,
        records_dir: Path | None = None,
        refresh_interval: float = 1.0,
    ) -> None:
        from ui import dialogs

        self.engine = engine
        self.controller = controller or TrayController(
            engine,
            prompt=dialogs.ask_domain,
            confirm=dialogs.confirm,
            info=dialogs.info,
            ask_server=dialogs.ask_server_settings,
            records_dir=records_dir,
        )
        self.refresh_interval = float(refresh_interval)
        self._icon = None
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()

    # -- menu --------------------------------------------------------------

    def _safe_action(self, fn):
        def handler(icon=None, item=None):
            try:
                fn()
            except Exception:
                _log.debug("tray action failed", exc_info=True)
            finally:
                self.refresh_once()

        return handler

    def _build_menu(self):
        import pystray

        c = self.controller
        return pystray.Menu(
            pystray.MenuItem(lambda item: c.status_text(), None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda item: "Resume" if c.state == "paused" else "Pause",
                self._safe_action(c.on_pause_resume),
                default=True,
            ),
            pystray.MenuItem("Force-proxy domain\u2026", self._safe_action(c.on_force_proxy)),
            pystray.MenuItem("Never proxy domain\u2026", self._safe_action(c.on_never_proxy)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Change server\u2026", self._safe_action(c.on_change_server)),
            pystray.MenuItem("Open records folder", self._safe_action(c.on_open_records)),
            pystray.MenuItem("Reload rules", self._safe_action(c.on_reload_rules)),
            pystray.MenuItem("Restart tunnel", self._safe_action(c.on_restart_tunnel)),
            pystray.MenuItem("Copy diagnostics", self._safe_action(c.on_copy_diagnostics)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit", self._safe_action(self.stop)),
        )

    # -- refresh -----------------------------------------------------------

    def refresh_once(self) -> None:
        """Update icon image, tooltip and dynamic menu text. Never raises."""
        icon = self._icon
        if icon is None:
            return
        try:
            icon.icon = make_icon(self.controller.state)
            icon.title = self.controller.title()
            icon.update_menu()
        except Exception:
            _log.debug("tray refresh failed", exc_info=True)

    def _refresh_loop(self) -> None:
        while not self._stopping.wait(self.refresh_interval):
            self.refresh_once()

    # -- lifecycle ---------------------------------------------------------

    def run(self) -> None:
        """Create the icon, start refreshing, and run the pystray loop."""
        import pystray

        self._stopping.clear()
        self._icon = pystray.Icon(
            self.ICON_NAME,
            make_icon(self.controller.state),
            self.controller.title(),
            self._build_menu(),
        )
        self._thread = threading.Thread(
            target=self._refresh_loop, name="tray-refresh", daemon=True
        )
        self._thread.start()
        try:
            self._icon.run()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stopping.set()
        icon = self._icon
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                _log.debug("icon.stop failed", exc_info=True)
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
