"""Engine facade: wires detector, store, prober, rule sets, sing-box controller and observer.

The UI (tray) talks only to this object.  It owns one background thread with an
asyncio loop that:

* polls ``detector.current()`` every ``poll_interval`` seconds (default 5 s);
* on first network or a network-key change: stops the old tunnel, loads the
  new profile, writes ``rules/<key>.json`` from ``store.blocked_hosts(key)``,
  starts sing-box for that key and resets the observer;
* checks ``controller.health()`` each poll and derives ``EngineState``
  (``starting | idle | active | paused | vm-down | error``);
* drives ``observer.tick()`` on its own cadence (default 1 s) when active.

The observer (``core.observer``, Lane D) is imported lazily inside
:meth:`_get_observer` so this module and its tests work even if that file is
unavailable; pass ``observer_factory`` to inject a fake.

Thread-safety: all state mutations happen under an ``RLock``; user callbacks
and network/process work are kept outside the lock where practical.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from core.config import AppPaths, load_state, save_state
from core.contracts import (
    DomainRecord,
    EngineState,
    Health,
    NetworkDetector,
    NetworkId,
    Prober,
    RuleSetWriter,
    SingBoxController,
    Store,
)
from core.ruleset import normalize_domain

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_host_input(raw: str) -> str:
    """Normalise user input (host, host:port, or URL) to a bare domain.

    Raises ``ValueError`` if the result is not a valid multi-label domain.
    """

    if not isinstance(raw, str):
        raise ValueError("host must be a string")
    text = raw.strip()
    if not text:
        raise ValueError("host is empty")
    if "://" in text:
        candidate = urlsplit(text).hostname or ""
    else:
        candidate = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in candidate:
            candidate = candidate.rsplit("@", 1)[1]
        if candidate.startswith("["):
            candidate = candidate.split("]", 1)[0] + "]"
        else:
            candidate = candidate.split(":", 1)[0]
    host = normalize_domain(candidate)
    if host is None:
        raise ValueError(f"not a valid domain name: {raw!r}")
    return host


class EngineImpl:
    """Concrete ``Engine`` implementation (frozen protocol in core.contracts)."""

    def __init__(
        self,
        detector: NetworkDetector,
        store: Store,
        prober: Prober,
        ruleset: RuleSetWriter,
        controller: SingBoxController,
        *,
        paths: AppPaths | None = None,
        observer_factory: Callable[[], Any] | None = None,
        clock: Callable[[], str] | None = None,
        poll_interval: float = 5.0,
        observer_interval: float = 1.0,
        on_state_change: Callable[[str], None] | None = None,
        server_manager: Any = None,
    ) -> None:
        if poll_interval <= 0:
            raise ValueError("poll_interval must be > 0")
        if observer_interval <= 0:
            raise ValueError("observer_interval must be > 0")
        self._detector = detector
        self._store = store
        self._prober = prober
        self._ruleset = ruleset
        self._controller = controller
        self._paths = paths or AppPaths()
        self._observer_factory = observer_factory
        self._clock = clock or _utc_now_iso
        self._server_manager = server_manager
        self.poll_interval = float(poll_interval)
        self.observer_interval = float(observer_interval)
        self._on_state_change = on_state_change

        self._lock = threading.RLock()
        self._state: EngineState = "starting"
        self._state_changed = False
        self._current: NetworkId | None = None
        self._paused = False
        self._started_controller = False
        self._start_error: str | None = None
        self._last_health: Health | None = None
        self._rules_paths: dict[str, Path] = {}
        self._tick_count = 0
        self._state_dirty = False
        self._clean_shutdown = True
        self._last_persisted_key: str | None = None

        self._observer: Any = None
        self._observer_loaded = False

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

        self._restore_persisted_state_locked()

    # -- persisted state ------------------------------------------------

    def _restore_persisted_state_locked(self) -> None:
        try:
            data = load_state(self._paths)
        except Exception:  # pragma: no cover - load_state already tolerant
            logger.exception("could not read persisted state")
            data = {}
        if not data:
            return
        paused = data.get("paused", False)
        self._paused = paused if isinstance(paused, bool) else False
        last_key = data.get("last_network_key")
        if isinstance(last_key, str) and last_key:
            self._last_persisted_key = last_key
        if data.get("clean_shutdown") is False:
            logger.warning("previous session did not shut down cleanly")

    def _persist_state_locked(self, *, clean_shutdown: bool | None = None) -> None:
        self._clean_shutdown = bool(clean_shutdown) if clean_shutdown is not None else False
        last_key = self._current.key if self._current is not None else self._last_persisted_key
        payload = {
            "schema": 1,
            "paused": self._paused,
            "last_network_key": last_key,
            "updated_at": self._clock(),
            "clean_shutdown": self._clean_shutdown,
        }
        try:
            save_state(self._paths, payload)
            self._last_persisted_key = last_key
        except Exception:
            logger.exception("failed to persist state.json")
        self._state_dirty = False

    # -- state derivation -----------------------------------------------

    def _set_state_locked(self, new_state: EngineState) -> None:
        if new_state != self._state:
            logger.info("engine state %s -> %s", self._state, new_state)
            self._state = new_state
            self._state_changed = True

    def _controller_error_locked(self) -> str | None:
        if self._start_error:
            return self._start_error
        cstate = getattr(self._controller, "state", None)
        if cstate == "error":
            return str(getattr(self._controller, "last_error", None) or "sing-box error")
        return None

    def _compute_state_locked(self) -> EngineState:
        if self._paused:
            return "paused"
        if self._controller_error_locked() is not None:
            return "error"
        if self._current is None:
            return "starting" if self._tick_count == 0 else "idle"
        if not self._started_controller:
            return "starting"
        cstate = getattr(self._controller, "state", None)
        if cstate in ("starting", "restarting"):
            return "starting"
        health = self._last_health
        if health is not None and not health.vm_reachable:
            return "vm-down"
        if self._blocked_hosts_locked():
            return "active"
        return "idle"

    def _refresh_state_locked(self) -> None:
        self._set_state_locked(self._compute_state_locked())

    def _notify_state(self) -> None:
        callback = self._on_state_change
        state: EngineState | None = None
        with self._lock:
            if self._state_changed:
                self._state_changed = False
                state = self._state
        if callback is not None and state is not None:
            try:
                callback(state)
            except Exception:
                logger.exception("on_state_change callback failed")

    # -- internals (lock held) ------------------------------------------

    def _write_rules_locked(self, net_key: str) -> set[str]:
        blocked = set(self._store.blocked_hosts(net_key))
        path = self._ruleset.write(net_key, blocked)
        if isinstance(path, (str, Path)):
            self._rules_paths[net_key] = Path(path)
        logger.debug("wrote rule set for %s with %d hosts", net_key, len(blocked))
        return blocked

    def _start_tunnel_locked(self) -> bool:
        net = self._current
        if net is None:
            return False
        key = net.key
        try:
            self._store.load(net)
            self._write_rules_locked(key)
        except Exception as exc:
            self._start_error = f"failed to load profile/rule set: {exc}"
            self._started_controller = False
            logger.exception("failed to prepare tunnel for %s", key)
            return False
        self._start_error = None
        try:
            self._controller.start(key)
        except Exception as exc:
            self._start_error = f"controller start failed: {exc}"
            self._started_controller = False
            logger.exception("controller start failed for %s", key)
            return False
        self._started_controller = True
        self._last_health = None
        return True

    def _stop_controller_locked(self) -> None:
        if self._started_controller:
            try:
                self._controller.stop()
            except Exception:
                logger.exception("controller stop failed")
            self._started_controller = False
        self._last_health = None

    def _switch_network_locked(self, net: NetworkId) -> None:
        if self._started_controller:
            try:
                self._controller.stop()
            except Exception:
                logger.exception("controller stop failed while switching network")
            self._started_controller = False
        self._last_health = None
        self._start_error = None
        self._current = net
        self._state_dirty = True
        logger.info(
            "network changed: key=%s label=%s subnet=%s",
            net.key,
            net.ssid or net.kind,
            net.subnet,
        )
        try:
            self._store.load(net)
        except Exception as exc:
            self._start_error = f"failed to load profile: {exc}"
            logger.exception("failed to load profile for %s", net.key)
            self._reset_observer_locked()
            return
        try:
            self._write_rules_locked(net.key)
        except Exception as exc:
            self._start_error = f"failed to write rule set: {exc}"
            logger.exception("failed to write rule set for %s", net.key)
        if not self._paused:
            self._start_tunnel_locked()
        self._reset_observer_locked()

    def _blocked_hosts_locked(self) -> set[str]:
        if self._current is None:
            return set()
        try:
            return set(self._store.blocked_hosts(self._current.key))
        except Exception:
            return set()

    def _check_health_locked(self) -> None:
        if self._paused or self._current is None or not self._started_controller:
            return
        try:
            self._last_health = self._controller.health()
        except Exception:
            logger.exception("controller health check failed")
            self._last_health = None

    def _require_current_locked(self) -> NetworkId:
        if self._current is None:
            raise RuntimeError("no active network")
        return self._current

    # -- observer -------------------------------------------------------

    def _get_observer(self) -> Any:
        if self._observer_loaded:
            return self._observer
        with self._lock:
            if self._observer_loaded:
                return self._observer
            self._observer_loaded = True
            try:
                if self._observer_factory is not None:
                    self._observer = self._observer_factory()
                else:
                    # Lazy import: core.observer is Lane D's module and may not
                    # exist yet; Engine still runs without the learning loop.
                    from core.observer import Observer

                    self._observer = Observer(
                        self._store,
                        self._prober,
                        self._ruleset,
                        self._controller,
                        current_key=lambda: self._current.key if self._current else None,
                        deny_hosts=getattr(self._prober, "deny_hosts", None),
                    )
            except Exception as exc:
                logger.info("observer unavailable (%s); learning loop disabled", exc)
                self._observer = None
            return self._observer

    def _reset_observer_locked(self) -> None:
        observer = self._observer
        if observer is None and not self._observer_loaded:
            observer = self._get_observer()
        if observer is None:
            return
        reset = getattr(observer, "reset", None)
        if callable(reset):
            try:
                reset()
            except Exception:
                logger.exception("observer reset failed")

    # -- public: lifecycle ----------------------------------------------

    def start(self) -> None:
        """Start the background polling/observer thread (idempotent)."""

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._restore_persisted_state_locked()
            self._refresh_state_locked()
            thread = threading.Thread(target=self._thread_main, name="engine-loop", daemon=True)
            self._thread = thread
            thread.start()
        self._notify_state()

    def shutdown(self) -> None:
        """Stop the background thread, stop sing-box and mark a clean shutdown."""

        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(5.0, self.poll_interval + 2.0))
        with self._lock:
            if self._started_controller or bool(getattr(self._controller, "running", False)):
                try:
                    self._controller.stop()
                except Exception:
                    logger.exception("controller stop failed during shutdown")
            self._started_controller = False
            self._last_health = None
            self._persist_state_locked(clean_shutdown=True)
            self._set_state_locked("paused" if self._paused else "idle")
        self._notify_state()

    # -- public: polling (also called by the thread) --------------------

    def poll_once(self) -> None:
        """One synchronous poll cycle (unit-testable without the thread)."""

        net = self._detector.current()
        with self._lock:
            self._tick_count += 1
            if net is None:
                if self._current is not None:
                    logger.info("network lost")
                    self._stop_controller_locked()
                    self._current = None
                    self._state_dirty = True
            elif self._current is None or net.key != self._current.key:
                self._switch_network_locked(net)
            else:
                # Same network; refresh metadata (SSID/BSSID/DNS may drift).
                self._current = net
            self._check_health_locked()
            self._refresh_state_locked()
            if self._state_dirty:
                self._persist_state_locked()
        self._notify_state()

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self._async_main())
        except Exception:  # pragma: no cover - defensive
            logger.exception("engine loop crashed")
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:
                pass
            try:
                loop.close()
            except Exception:
                pass
            self._loop = None

    async def _async_main(self) -> None:
        observer_task: asyncio.Task[Any] | None = None
        if self._get_observer() is not None and hasattr(self._observer, "tick"):
            observer_task = asyncio.create_task(self._observer_loop(), name="engine-observer")
        try:
            while not self._stop.is_set():
                try:
                    self.poll_once()
                except Exception:
                    logger.exception("engine poll failed")
                await self._async_wait(self.poll_interval)
        finally:
            if observer_task is not None:
                observer_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await observer_task

    async def _observer_loop(self) -> None:
        while not self._stop.is_set():
            observer = self._observer
            if observer is not None:
                with self._lock:
                    active = (
                        not self._paused
                        and self._current is not None
                        and self._started_controller
                    )
                if active:
                    try:
                        await observer.tick()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("observer tick failed")
            await self._async_wait(self.observer_interval)

    async def _async_wait(self, timeout: float) -> None:
        try:
            await asyncio.get_running_loop().run_in_executor(None, self._stop.wait, timeout)
        except asyncio.CancelledError:
            raise

    # -- public: Engine protocol ----------------------------------------

    @property
    def state(self) -> EngineState:
        with self._lock:
            return self._state

    def pause(self) -> None:
        with self._lock:
            if self._paused:
                return
            self._paused = True
            self._stop_controller_locked()
            self._state_dirty = True
            self._refresh_state_locked()
            self._persist_state_locked()
        self._notify_state()

    def resume(self) -> None:
        with self._lock:
            if not self._paused:
                return
            self._paused = False
            self._state_dirty = True
            if self._current is not None:
                self._start_tunnel_locked()
                self._reset_observer_locked()
            self._check_health_locked()
            self._refresh_state_locked()
            self._persist_state_locked()
        self._notify_state()

    def force_proxy(self, host: str) -> None:
        normalized = normalize_host_input(host)
        with self._lock:
            net = self._require_current_locked()
            key = net.key
            self._store.load(net)
            # Manual override from the tray ("Force-proxy domain"): blocked with
            # full confidence and the dedicated "manual" method label.
            record = DomainRecord(
                blocked=True,
                confidence=1.0,
                method="manual",
                last_checked=self._clock(),
                ttl=3600,
            )
            self._store.record(key, normalized, record)
            try:
                self._store.remove_whitelist(key, normalized)
            except Exception:
                logger.exception("could not clear whitelist entry for %s", normalized)
            self._write_rules_locked(key)
            self._reload_controller_locked()
            self._check_health_locked()
            self._refresh_state_locked()
        logger.info("force_proxy applied: %s", normalized)
        self._notify_state()

    def never_proxy(self, host: str) -> None:
        normalized = normalize_host_input(host)
        with self._lock:
            net = self._require_current_locked()
            key = net.key
            self._store.load(net)
            self._store.add_whitelist(key, normalized)
            self._write_rules_locked(key)
            self._reload_controller_locked()
            self._check_health_locked()
            self._refresh_state_locked()
        logger.info("never_proxy applied: %s", normalized)
        self._notify_state()

    def reload_rules(self) -> None:
        with self._lock:
            if self._current is None:
                return
            self._write_rules_locked(self._current.key)
            self._reload_controller_locked()
            self._refresh_state_locked()
        self._notify_state()

    def restart_tunnel(self) -> None:
        with self._lock:
            if self._current is None:
                return
            if self._started_controller:
                try:
                    self._controller.stop()
                except Exception:
                    logger.exception("controller stop failed during restart_tunnel")
                self._started_controller = False
            self._last_health = None
            if not self._paused:
                self._start_tunnel_locked()
            self._refresh_state_locked()
        self._notify_state()

    def server_settings(self) -> dict[str, Any]:
        """Non-secret current target-server values for the tray dialog."""

        manager = self._server_manager
        if manager is None:
            return {}
        current = getattr(manager, "current", None)
        if not callable(current):
            return {}
        try:
            values = current()
        except Exception:
            logger.debug("could not read server settings", exc_info=True)
            return {}
        return dict(values) if isinstance(values, Mapping) else {}

    def update_server_settings(self, values: Mapping[str, Any]) -> dict[str, Any]:
        """Persist new target-server settings and restart the tunnel.

        ``values`` may leave UUID / public key / short ID blank to keep the
        stored ones.  Raises ``ValueError`` for invalid input or when no server
        manager is configured (e.g. the fake engine in tests).
        """

        manager = self._server_manager
        if manager is None:
            raise ValueError("changing the target server is not supported by this engine")
        apply_fn = getattr(manager, "apply", None)
        if not callable(apply_fn):
            raise ValueError("server manager cannot apply settings")

        summary = apply_fn(values)
        with self._lock:
            if self._current is not None and self._started_controller and not self._paused:
                try:
                    self._controller.reload()
                except Exception:
                    logger.exception("controller reload failed after server change")
            self._last_health = None
            self._check_health_locked()
            self._refresh_state_locked()
        self._notify_state()
        return dict(summary) if isinstance(summary, Mapping) else {}

    def current_network(self) -> NetworkId | None:
        with self._lock:
            return self._current

    def blocked_count(self) -> int:
        with self._lock:
            return len(self._blocked_hosts_locked())

    def diagnostics(self) -> dict[str, Any]:
        """Summary dict safe to show/copy from the tray (no secret values)."""

        with self._lock:
            net = self._current
            health = self._last_health
            rules_path = self._rules_paths.get(net.key) if net is not None else None
            return {
                "state": self._state,
                "paused": self._paused,
                "network_key": net.key if net is not None else None,
                "network_label": (net.ssid or net.kind) if net is not None else None,
                "network_kind": net.kind if net is not None else None,
                "subnet": net.subnet if net is not None else None,
                "blocked_count": len(self._blocked_hosts_locked()),
                "vm_reachable": bool(health.vm_reachable) if health is not None else None,
                "vm_rtt_ms": health.rtt_ms if health is not None else None,
                "health_last_check": health.last_check if health is not None else None,
                "sing_box_state": getattr(self._controller, "state", None),
                "controller_started": self._started_controller,
                "last_error": self._controller_error_locked(),
                "rules_path": str(rules_path) if rules_path is not None else None,
                "thread_alive": bool(self._thread is not None and self._thread.is_alive()),
                "poll_interval_s": self.poll_interval,
            }

    # -- helpers used by actions ----------------------------------------

    def _reload_controller_locked(self) -> None:
        if not self._started_controller or self._paused:
            return
        try:
            self._controller.reload()
        except Exception as exc:
            logger.exception("controller reload failed")
            self._start_error = None
            cstate = getattr(self._controller, "state", None)
            if cstate == "error":
                # Controller reports its own error via state/last_error.
                return
            logger.warning("controller reload raised but state is %r: %s", cstate, exc)
