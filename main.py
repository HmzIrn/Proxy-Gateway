"""Proxy Gateway application entry point.

Wires the concrete components together and runs the tray UI:

* single-instance guard (Windows named mutex ``Local\\ProxyGatewayAgent``)
* rotating log under ``%LOCALAPPDATA%\\ProxyGateway\\logs``
* DPAPI-protected ``secrets.json`` -> ``SingBoxSupervisor`` + ``EngineImpl``
* ``TrayApp`` on the main thread; ``EngineImpl.shutdown()`` on exit

Run from source::

    python main.py

PyInstaller entry script (see ``deploy/windows/proxy-agent.spec``)::

    pyinstaller --clean --noconfirm deploy/windows/proxy-agent.spec
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import sys
import threading
from typing import Any

from core.config import (
    AppPaths,
    DpapiProtector,
    SecretsProtector,
    ensure_clash_secret,
    load_prefs,
    load_secrets,
    make_config_writer,
    setup_logging,
)
from core.engine import EngineImpl
from core.netid import NetworkDetector
from core.prober import Prober
from core.ruleset import RuleSetWriter
from core.server import ServerSettingsManager
from core.store import Store
from core.supervisor import SingBoxSupervisor

logger = logging.getLogger("proxy_gateway")

MUTEX_NAME = "Local\\ProxyGatewayAgent"
ERROR_ALREADY_EXISTS = 183


# ---------------------------------------------------------------------------
# Single instance
# ---------------------------------------------------------------------------


class _Win32MutexApi:
    """Tiny adapter over kernel32 with last-error captured correctly."""

    def __init__(self) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        self._k32 = kernel32
        self._last_error = 0

    def CreateMutexW(self, attrs: Any, initial_owner: bool, name: str) -> int:  # noqa: N802
        handle = self._k32.CreateMutexW(attrs, initial_owner, name)
        self._last_error = ctypes.get_last_error()
        return int(handle or 0)

    def GetLastError(self) -> int:  # noqa: N802
        return self._last_error

    def CloseHandle(self, handle: int) -> bool:  # noqa: N802
        return bool(self._k32.CloseHandle(handle))


class SingleInstance:
    """Windows named-mutex single-instance guard (no-op off Windows).

    ``api`` is injectable for tests; the real one uses ``CreateMutexW`` from
    kernel32. If the mutex API itself fails we fail open (allow startup) and
    log a warning rather than refusing to run.
    """

    def __init__(self, name: str = MUTEX_NAME, api: Any = None) -> None:
        self.name = name
        self._api = api
        self._handle: int | None = None
        self.already_running = False

    def acquire(self) -> bool:
        if self._handle is not None:
            return True
        api = self._api
        if api is None:
            if sys.platform != "win32":
                return True
            try:
                api = _Win32MutexApi()
            except Exception:
                logger.warning("single-instance mutex unavailable; continuing", exc_info=True)
                return True
        try:
            handle = api.CreateMutexW(None, False, self.name)
            if not handle:
                logger.warning(
                    "CreateMutexW failed (error %s); continuing without single-instance guard",
                    api.GetLastError(),
                )
                return True
            if api.GetLastError() == ERROR_ALREADY_EXISTS:
                self.already_running = True
                api.CloseHandle(handle)
                return False
            self._handle = handle
            return True
        except Exception:
            logger.warning("single-instance mutex error; continuing", exc_info=True)
            return True

    def release(self) -> None:
        handle = self._handle
        self._handle = None
        if handle is None:
            return
        api = self._api
        if api is None and sys.platform == "win32":
            try:
                api = _Win32MutexApi()
            except Exception:
                api = None
        if api is not None:
            try:
                api.CloseHandle(handle)
            except Exception:
                logger.debug("CloseHandle failed", exc_info=True)

    def __enter__(self) -> "SingleInstance":
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------


def build_engine(
    paths: AppPaths | None = None,
    *,
    protector: SecretsProtector | None = None,
    prefs: Any = None,
    secrets: dict[str, Any] | None = None,
) -> EngineImpl:
    """Build the real ``EngineImpl`` and its concrete collaborators.

    Raises ``FileNotFoundError`` when ``secrets.json`` has not been imported
    (``python -m core.config import deploy/vm/credentials.txt``).
    """

    paths = paths or AppPaths()
    protector = protector or DpapiProtector()
    paths.ensure()
    prefs = prefs or load_prefs(paths)
    if secrets is None:
        secrets = load_secrets(paths, protector)
    clash_secret = ensure_clash_secret(paths, secrets, protector)

    detector = NetworkDetector()
    store = Store(paths.root)
    prober = Prober(store=store, deny_hosts=[str(secrets["ip"])])
    ruleset = RuleSetWriter(paths.rules_dir)

    config_writer = make_config_writer(paths, None, secrets, prefs, clash_secret=clash_secret)
    controller = SingBoxSupervisor(
        binary=paths.singbox_binary,
        runtime_config_path=paths.singbox_runtime_json,
        clash_secret=clash_secret,
        vm_host=str(secrets["ip"]),
        vm_port=int(secrets["port"]),
        config_writer=config_writer,
        clash_host="127.0.0.1",
        clash_port=prefs.clash_port,
        log_path=paths.logs_dir / "sing-box.log",
    )

    def _apply_server(updated: dict[str, Any]) -> None:
        """Rebuild the runtime config for a newly saved target server."""

        new_secret = str(updated["clash_secret"])
        new_writer = make_config_writer(
            paths, None, updated, prefs, clash_secret=new_secret
        )
        controller.update_target(
            vm_host=str(updated["ip"]),
            vm_port=int(updated["port"]),
            config_writer=new_writer,
            clash_secret=new_secret,
        )

    server_manager = ServerSettingsManager(paths, protector, on_apply=_apply_server)

    return EngineImpl(
        detector,
        store,
        prober,
        ruleset,
        controller,
        paths=paths,
        server_manager=server_manager,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _notify_missing_secrets(paths: AppPaths) -> None:
    message = (
        "Proxy Gateway cannot start: the VM credentials have not been imported.\n\n"
        f"Expected: {paths.secrets_json}\n\n"
        "Run once from the repository:\n"
        "  python -m core.config import deploy/vm/credentials.txt"
    )
    logger.error("secrets missing at %s", paths.secrets_json)
    try:
        from ui import dialogs

        dialogs.info("Proxy Gateway", message)
    except Exception:
        logger.error(message)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proxy-agent", description="Proxy Gateway tray agent")
    parser.add_argument(
        "--root",
        default=None,
        help="Override data root (default: %%LOCALAPPDATA%%\\ProxyGateway)",
    )
    parser.add_argument(
        "--smoke-seconds",
        type=float,
        default=0.0,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)

    paths = AppPaths(args.root)
    paths.ensure()
    setup_logging(paths, "agent")
    logger.info("Proxy Gateway starting (root=%s)", paths.root)

    instance = SingleInstance()
    if not instance.acquire():
        logger.info("another instance is already running; exiting")
        return 0
    try:
        prefs = load_prefs(paths)
        try:
            engine = build_engine(paths, prefs=prefs)
        except FileNotFoundError:
            _notify_missing_secrets(paths)
            return 2
        except Exception:
            logger.exception("failed to build engine")
            return 3

        engine.start()
        try:
            from ui.tray import TrayApp

            tray = TrayApp(engine)
            if args.smoke_seconds > 0:
                logger.info("smoke run: will stop tray after %.1fs", args.smoke_seconds)
                timer = threading.Timer(args.smoke_seconds, tray.stop)
                timer.daemon = True
                timer.start()
            tray.run()
        finally:
            engine.shutdown()
        return 0
    finally:
        instance.release()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
