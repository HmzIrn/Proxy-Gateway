"""sing-box process supervisor and Clash API client (``SingBoxController``).

Verified against the real sing-box 1.14.9 Windows binary (2026-12-17):

* ``PUT /configs?force=true`` and ``PUT /providers/rules/<name>`` are **stubs**
  in 1.14.9 — they answer ``204 No Content`` and do nothing (see
  ``experimental/clashapi/configs.go``: ``func updateConfigs(...) {
  render.NoContent(w, r) }``).  Rewriting the rule-set file or the config file
  while the process runs has no effect until restart.
* Therefore :meth:`SingBoxSupervisor.reload` defaults to **restart-in-place**
  (re-render the runtime config, stop the process, start it again, wait for
  Clash API readiness).  Existing connections drop; this is recorded as a
  deviation from DECISIONS D8.  ``reload_mode="api"`` still issues the
  documented ``PUT /configs?force=true`` with ``{"path": ...}`` and falls back
  to restart on HTTP error (kept for forward compatibility / other versions).
* The API is still used for health (``/`` TCP readiness) and connection
  accounting (``GET /connections`` with ``Authorization: Bearer <secret>``).

The supervisor never touches the network in unit tests: process creation,
HTTP calls, TCP connects, the clock and the sleep function are all injectable.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from core.contracts import ConnSnapshot, Health

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000
_READY_POLL_STEP = 0.1
_MAX_RELOAD_MODES = ("restart", "api", "api_then_restart")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Default injectable OS helpers
# ---------------------------------------------------------------------------


def default_tcp_connect(host: str, port: int, timeout: float) -> bool:
    """Best-effort TCP connect probe (closed socket); never raises."""

    if not host or not port:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def default_http_opener(
    method: str,
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 1.0,
) -> tuple[int, bytes]:
    """Minimal urllib HTTP client returning ``(status, body)``.

    Non-2xx responses are returned as ``(code, body)`` rather than raised.
    Transport errors propagate to the caller.
    """

    request = urllib.request.Request(
        url, data=data, headers=dict(headers or {}), method=method.upper()
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(getattr(response, "status", 200)), response.read()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        except Exception:  # pragma: no cover - defensive
            body = b""
        return int(exc.code), body


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == 259  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _terminate_pid(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(0x0001, False, int(pid))  # PROCESS_TERMINATE
            if not handle:
                return False
            try:
                return bool(kernel32.TerminateProcess(handle, 1))
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False


def _as_int(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------


class SingBoxSupervisor:
    """Owns one sing-box process and exposes the ``SingBoxController`` API."""

    def __init__(
        self,
        *,
        binary: Path | str,
        runtime_config_path: Path | str,
        clash_secret: str,
        vm_host: str,
        vm_port: int,
        config_writer: Callable[[str], Path],
        clash_host: str = "127.0.0.1",
        clash_port: int = 9090,
        log_path: Path | str | None = None,
        process_factory: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] | None = None,
        ready_timeout: float = 8.0,
        health_timeout: float = 2.0,
        restart_backoff: Sequence[float] = (1, 2, 4, 8, 16, 32, 60),
        max_restarts: int = 5,
        tcp_connect: Callable[[str, int, float], bool] | None = None,
        http_opener: Callable[..., tuple[int, bytes]] | None = None,
        health_cache_ttl: float = 5.0,
        reload_mode: str = "restart",
        kill_orphan: bool = True,
        start_monitor: bool = True,
    ) -> None:
        if not clash_secret:
            raise ValueError("clash_secret must be non-empty")
        if ready_timeout <= 0 or health_timeout <= 0:
            raise ValueError("timeouts must be > 0")
        if reload_mode not in _MAX_RELOAD_MODES:
            raise ValueError(f"reload_mode must be one of {_MAX_RELOAD_MODES}")
        if not restart_backoff:
            raise ValueError("restart_backoff must not be empty")
        if max_restarts < 0:
            raise ValueError("max_restarts must be >= 0")

        self.binary = Path(binary)
        self.runtime_config_path = Path(runtime_config_path)
        self.clash_secret = clash_secret
        self.clash_host = clash_host
        self.clash_port = int(clash_port)
        self.vm_host = vm_host
        self.vm_port = int(vm_port)
        self._config_writer = config_writer
        self._log_path = Path(log_path) if log_path is not None else None
        self._process_factory = process_factory
        self._clock = clock
        self._sleeper = sleeper
        self.ready_timeout = float(ready_timeout)
        self.health_timeout = float(health_timeout)
        self.restart_backoff = tuple(float(item) for item in restart_backoff)
        self.max_restarts = int(max_restarts)
        self._tcp_connect = tcp_connect or default_tcp_connect
        self._http_opener = http_opener or default_http_opener
        self.health_cache_ttl = float(health_cache_ttl)
        self.reload_mode = reload_mode
        self._kill_orphan_enabled = kill_orphan
        self._start_monitor = start_monitor

        self._lock = threading.RLock()
        self.state: str = "stopped"  # stopped | starting | running | restarting | error
        self.last_error: str | None = None
        self._proc: Any = None
        self._log_handle: Any = None
        self._monitor: threading.Thread | None = None
        self._monitor_stop: threading.Event | None = None
        self._net_key: str | None = None
        self._rendered_path: Path | None = None
        self._restart_attempts = 0
        self._health_cache: tuple[float, Health] | None = None

    # -- introspectable properties ------------------------------------

    @property
    def pid(self) -> int | None:
        proc = self._proc
        if proc is None:
            return None
        return getattr(proc, "pid", None)

    @property
    def running(self) -> bool:
        proc = self._proc
        if proc is None:
            return False
        try:
            return proc.poll() is None
        except Exception:
            return False

    @property
    def current_key(self) -> str | None:
        return self._net_key

    # -- pid file / orphans -------------------------------------------

    def _pid_file(self) -> Path:
        return self.runtime_config_path.with_suffix(".pid")

    def _read_pid_file(self) -> int | None:
        try:
            text = self._pid_file().read_text(encoding="utf-8").strip()
            return int(text) if text.isdigit() else None
        except (OSError, ValueError):
            return None

    def _write_pid_file(self, pid: int | None) -> None:
        path = self._pid_file()
        try:
            if pid is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"{pid}\n", encoding="utf-8")
        except OSError:
            logger.debug("could not update pid file %s", path)

    def _kill_orphan_locked(self) -> None:
        if not self._kill_orphan_enabled:
            return
        pid = self._read_pid_file()
        if pid is None or not _pid_alive(pid):
            self._write_pid_file(None)
            return
        if self._proc is not None and getattr(self._proc, "pid", None) == pid:
            return
        logger.warning("reaping orphan sing-box process pid=%s", pid)
        _terminate_pid(pid)
        self._write_pid_file(None)

    # -- process lifecycle (all *_locked helpers require self._lock) ---

    def _render(self, net_key: str) -> Path:
        rendered = self._config_writer(net_key)
        path = Path(rendered) if rendered else self.runtime_config_path
        self._rendered_path = path
        return path

    def _open_log_locked(self) -> Any:
        if self._log_path is None:
            return subprocess.DEVNULL
        try:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            handle = open(self._log_path, "ab")
        except OSError as exc:
            logger.warning("cannot open sing-box log %s: %s", self._log_path, exc)
            return subprocess.DEVNULL
        self._log_handle = handle
        return handle

    def _close_log_locked(self) -> None:
        handle = self._log_handle
        self._log_handle = None
        if handle is not None and handle is not subprocess.DEVNULL:
            try:
                handle.close()
            except Exception:
                pass

    def _spawn_process_locked(self, config_path: Path) -> Any:
        args = [str(self.binary), "run", "-c", str(config_path)]
        log_target = self._open_log_locked()
        kwargs: dict[str, Any] = {
            "stdout": log_target,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
        }
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        proc = self._process_factory(args, **kwargs)
        self._proc = proc
        self._write_pid_file(getattr(proc, "pid", None))
        logger.info(
            "started sing-box pid=%s key=%s config=%s",
            getattr(proc, "pid", None),
            self._net_key,
            config_path,
        )
        return proc

    def _terminate_proc(self, proc: Any, timeout: float = 5.0) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
        except Exception:
            logger.exception("error while terminating sing-box process")

    def _detach_locked(self) -> tuple[Any, threading.Thread | None]:
        """Signal the monitor and detach the current process without waiting."""

        stop_event = self._monitor_stop
        self._monitor_stop = None
        if stop_event is not None:
            stop_event.set()
        proc = self._proc
        self._proc = None
        thread = self._monitor
        self._monitor = None
        self._write_pid_file(None)
        return proc, thread

    def _join_monitor(self, thread: threading.Thread | None, timeout: float = 5.0) -> None:
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def _spawn_monitor_locked(self) -> None:
        if not self._start_monitor:
            return
        stop_event = threading.Event()
        self._monitor_stop = stop_event
        thread = threading.Thread(
            target=self._monitor_loop,
            args=(stop_event,),
            name="singbox-monitor",
            daemon=True,
        )
        self._monitor = thread
        thread.start()

    # -- waiting helpers ------------------------------------------------

    def _sleep_once(self, seconds: float) -> None:
        if self._sleeper is not None:
            self._sleeper(seconds)
        else:
            time.sleep(seconds)

    def _sleep_interruptible(self, seconds: float, stop_event: threading.Event) -> bool:
        """Sleep up to ``seconds``; return True if ``stop_event`` was set."""

        if seconds <= 0:
            return stop_event.is_set()
        if self._sleeper is not None:
            if stop_event.is_set():
                return True
            self._sleeper(seconds)
            return stop_event.is_set()
        return stop_event.wait(seconds)

    def _clash_alive(self) -> bool:
        try:
            return bool(self._tcp_connect(self.clash_host, self.clash_port, 0.3))
        except Exception:
            return False

    def _wait_ready(self, *, proc: Any = None, timeout: float | None = None) -> bool:
        budget = self.ready_timeout if timeout is None else timeout
        deadline = self._clock() + budget
        while True:
            target = proc if proc is not None else self._proc
            if target is None:
                return False
            try:
                if target.poll() is not None:
                    return False
            except Exception:
                return False
            if self._clash_alive():
                return True
            if self._clock() >= deadline:
                return False
            self._sleep_once(_READY_POLL_STEP)

    # -- public: start / stop -------------------------------------------

    def start(self, net_key: str) -> None:
        """Render the config for ``net_key``, launch sing-box and wait until ready."""

        with self._lock:
            self._net_key = net_key
            self._restart_attempts = 0
            self._health_cache = None
            self.last_error = None
            self.state = "starting"
            self._kill_orphan_locked()
            old_proc, old_thread = self._detach_locked()
            self._close_log_locked()

        # Tear down any previous instance outside the lock so a monitor
        # thread can finish its backoff checks without deadlocking.
        self._terminate_proc(old_proc)
        self._join_monitor(old_thread)

        with self._lock:
            try:
                config_path = self._render(net_key)
                self._spawn_process_locked(config_path)
            except Exception as exc:
                self.last_error = f"failed to launch sing-box: {exc}"
                self.state = "error"
                logger.exception("failed to launch sing-box")
                return
            ready = self._wait_ready()
            if ready:
                self.state = "running"
                self.last_error = None
            else:
                proc = self._proc
                code = proc.poll() if proc is not None else None
                self.state = "error"
                if code is not None:
                    self.last_error = f"sing-box exited during startup (code {code})"
                else:
                    self.last_error = f"sing-box clash API not ready within {self.ready_timeout:g}s"
                logger.error("%s", self.last_error)
            self._spawn_monitor_locked()

    def stop(self) -> None:
        """Stop the process, its monitor thread and clear the pid file."""

        with self._lock:
            proc, thread = self._detach_locked()
            self._close_log_locked()
            self._health_cache = None
        self._terminate_proc(proc)
        self._join_monitor(thread)
        with self._lock:
            self.state = "stopped"

    def update_target(
        self,
        *,
        vm_host: str | None = None,
        vm_port: int | None = None,
        config_writer: Callable[[str], Path] | None = None,
        clash_secret: str | None = None,
    ) -> None:
        """Point the supervisor at a different VM / config writer.

        Called after the tray edits the target server.  The caller is
        responsible for re-rendering and restarting (``reload()``); this method
        only swaps the target fields and drops the cached health result.
        """

        with self._lock:
            if vm_host is not None:
                host = str(vm_host).strip()
                if not host:
                    raise ValueError("vm_host must not be empty")
                self.vm_host = host
            if vm_port is not None:
                port = int(vm_port)
                if not (1 <= port <= 65535):
                    raise ValueError("vm_port must be between 1 and 65535")
                self.vm_port = port
            if config_writer is not None:
                self._config_writer = config_writer
            if clash_secret is not None:
                secret = str(clash_secret)
                if not secret:
                    raise ValueError("clash_secret must not be empty")
                self.clash_secret = secret
            self._health_cache = None

    # -- monitor / restart policy --------------------------------------

    def _backoff_delay(self, index: int) -> float:
        if index < 0:
            index = 0
        if index >= len(self.restart_backoff):
            return self.restart_backoff[-1]
        return self.restart_backoff[index]

    def _monitor_loop(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set():
            proc = self._proc
            if proc is None:
                return
            try:
                code = proc.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                continue
            except Exception:
                return
            if stop_event.is_set():
                return
            if self._proc is not proc:
                return
            logger.warning("sing-box pid=%s exited unexpectedly (code=%s)", getattr(proc, "pid", None), code)
            self._restart_after_exit(proc, stop_event, code)
            return

    def _restart_after_exit(
        self, proc: Any, stop_event: threading.Event, returncode: Any, *, re_render: bool = True
    ) -> bool:
        """Handle one unexpected exit: backoff, relaunch, wait ready.

        Returns True when a replacement process is ready and the monitor
        should keep running, False when restarts were exhausted/stopped.
        """

        with self._lock:
            if stop_event.is_set() or self._proc is not proc:
                return False
            # Detach the dead process and its log handle.
            self._proc = None
            self._write_pid_file(None)
            self._close_log_locked()
            if self._restart_attempts == 0:
                self._health_cache = None

        attempt = 0
        last_code = returncode
        while True:
            if stop_event.is_set():
                return False
            attempt = self._restart_attempts + 1
            if attempt > self.max_restarts:
                with self._lock:
                    if not stop_event.is_set():
                        self.state = "error"
                        self.last_error = (
                            f"sing-box exited (code {last_code}) and exceeded "
                            f"{self.max_restarts} restart attempts"
                        )
                        self._restart_attempts = self.max_restarts
                        self._proc = None
                        self._write_pid_file(None)
                        self._close_log_locked()
                logger.error("sing-box restart limit reached (%d); giving up", self.max_restarts)
                return False

            delay = self._backoff_delay(attempt - 1)
            logger.warning(
                "restarting sing-box in %.1fs (attempt %d/%d, last code=%s)",
                delay,
                attempt,
                self.max_restarts,
                last_code,
            )
            if self._sleep_interruptible(delay, stop_event):
                return False

            with self._lock:
                if stop_event.is_set() or self._net_key is None:
                    return False
                self.state = "restarting"
                self._restart_attempts = attempt
                try:
                    config_path = self._render(self._net_key) if re_render else (
                        self._rendered_path or self.runtime_config_path
                    )
                    new_proc = self._spawn_process_locked(config_path)
                except Exception as exc:
                    self.last_error = f"failed to relaunch sing-box: {exc}"
                    logger.exception("failed to relaunch sing-box")
                    last_code = None
                    continue
            # Do not hold the lock while waiting: stop() must be able to interrupt.
            ready = self._wait_ready(proc=new_proc)
            if ready and new_proc.poll() is None:
                with self._lock:
                    if stop_event.is_set() or self._proc is not new_proc:
                        return False
                    self.state = "running"
                    self.last_error = None
                    self._restart_attempts = 0
                    self._health_cache = None
                    logger.info("sing-box restarted (pid=%s)", getattr(new_proc, "pid", None))
                return True
            with self._lock:
                if stop_event.is_set() or self._proc is not new_proc:
                    return False
                last_code = new_proc.poll()
                self._proc = None
                self._write_pid_file(None)
                self._close_log_locked()
                if last_code is None:
                    self.last_error = (
                        f"restarted sing-box not ready within {self.ready_timeout:g}s"
                    )
            if last_code is None:
                self._terminate_proc(new_proc)

    # -- reload ---------------------------------------------------------

    def _api_reload(self, config_path: Path) -> bool:
        """``PUT /configs?force=true`` with ``{"path": ...}``.

        On sing-box 1.14.9 this returns 204 but is a no-op (see module
        docstring); kept for forward compatibility and tested request shape.
        """

        try:
            status, body = self._api_request(
                "PUT",
                "/configs?force=true",
                body={"path": str(config_path)},
                timeout=self.health_timeout,
            )
            if 200 <= status < 300:
                logger.info("sing-box reload API accepted config path (status %s)", status)
                return True
            logger.warning(
                "sing-box reload API rejected request (status %s): %s",
                status,
                body[:200].decode("utf-8", errors="replace"),
            )
        except Exception as exc:
            logger.warning("sing-box reload API request failed: %s", exc)
        return False

    def reload(self) -> None:
        """Apply a newly written rule set.

        Default ``reload_mode="restart"``: re-render the config and restart the
        process in place (sing-box 1.14.9 has no working config hot-reload).
        ``"api"`` tries the Clash API first and falls back to restart.
        ``"api_then_restart"`` fires the API call then always restarts.
        """

        with self._lock:
            key = self._net_key
            if not key:
                logger.warning("reload called before start(); ignoring")
                return
            was_stopped = self.state == "stopped" or self._proc is None
            try:
                path = self._render(key)
            except Exception as exc:
                self.last_error = f"failed to render runtime config: {exc}"
                logger.exception("failed to render runtime config")
                return
            if was_stopped:
                return
            mode = self.reload_mode

        if mode in ("api", "api_then_restart"):
            accepted = self._api_reload(path)
            if mode == "api" and accepted:
                return
        self._restart_in_place(path)

    def _restart_in_place(self, config_path: Path) -> None:
        with self._lock:
            proc, thread = self._detach_locked()
            self._close_log_locked()
            self._health_cache = None
        self._terminate_proc(proc)
        self._join_monitor(thread)

        with self._lock:
            key = self._net_key
            if not key:
                return
            self.state = "starting"
            self._restart_attempts = 0
            try:
                proc = self._spawn_process_locked(config_path)
            except Exception as exc:
                self.state = "error"
                self.last_error = f"failed to restart sing-box after reload: {exc}"
                logger.exception("failed to restart sing-box after reload")
                return
            ready = self._wait_ready()
            if ready and proc.poll() is None:
                self.state = "running"
                self.last_error = None
            else:
                self.state = "error"
                code = proc.poll()
                self.last_error = (
                    f"sing-box exited during reload restart (code {code})"
                    if code is not None
                    else f"sing-box not ready after reload restart within {self.ready_timeout:g}s"
                )
                logger.error("%s", self.last_error)
            self._spawn_monitor_locked()

    # -- health ---------------------------------------------------------

    def _probe_health(self) -> Health:
        if not self.running or not self._clash_alive():
            return Health(vm_reachable=False, rtt_ms=None, last_check=utc_now_iso())
        started = self._clock()
        try:
            reachable = bool(self._tcp_connect(self.vm_host, self.vm_port, self.health_timeout))
        except Exception:
            reachable = False
        if not reachable:
            return Health(vm_reachable=False, rtt_ms=None, last_check=utc_now_iso())
        elapsed = max(0.0, self._clock() - started)
        return Health(
            vm_reachable=True,
            rtt_ms=int(round(elapsed * 1000.0)),
            last_check=utc_now_iso(),
        )

    def health(self) -> Health:
        """VM reachability + RTT, cached for ``health_cache_ttl`` seconds."""

        with self._lock:
            now = self._clock()
            cached = self._health_cache
            if cached is not None and (now - cached[0]) < self.health_cache_ttl:
                return cached[1]
            result = self._probe_health()
            self._health_cache = (now, result)
            return result

    # -- Clash API ------------------------------------------------------

    def _api_request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | bytes | None = None,
        timeout: float = 1.0,
    ) -> tuple[int, bytes]:
        url = f"http://{self.clash_host}:{self.clash_port}{path}"
        data: bytes | None
        if isinstance(body, Mapping):
            data = json.dumps(body).encode("utf-8")
        else:
            data = body
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self.clash_secret}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        return self._http_opener(method, url, data=data, headers=headers, timeout=timeout)

    def connections(self) -> list[ConnSnapshot]:
        """Return live connections from ``GET /connections``; ``[]`` on error."""

        try:
            status, body = self._api_request("GET", "/connections", timeout=1.0)
            if status != 200:
                logger.debug("GET /connections returned status %s", status)
                return []
            payload = json.loads(body.decode("utf-8", errors="replace"))
        except Exception as exc:
            logger.debug("GET /connections failed: %s", exc)
            return []
        if isinstance(payload, Mapping):
            raw_items = payload.get("connections") or []
        elif isinstance(payload, list):
            raw_items = payload
        else:
            return []
        if not isinstance(raw_items, list):
            return []
        snapshots: list[ConnSnapshot] = []
        for item in raw_items:
            snapshot = _parse_connection(item)
            if snapshot is not None:
                snapshots.append(snapshot)
        return snapshots


def _parse_connection(item: Any) -> ConnSnapshot | None:
    if not isinstance(item, Mapping):
        return None
    conn_id = item.get("id")
    if not isinstance(conn_id, str) or not conn_id:
        return None
    metadata = item.get("metadata")
    if not isinstance(metadata, Mapping):
        metadata = {}

    host: str | None = None
    for candidate in (
        metadata.get("host"),
        metadata.get("sniffHost"),
        metadata.get("destinationIP"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            host = candidate.strip()
            break

    chains_raw = item.get("chains")
    chains = [str(entry) for entry in chains_raw] if isinstance(chains_raw, list) else []

    started = item.get("start")
    started_str = started if isinstance(started, str) else ""

    process: str | None = None
    for candidate in (
        metadata.get("processPath"),
        item.get("process"),
        metadata.get("process"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            process = candidate.strip()
            break

    return ConnSnapshot(
        id=conn_id,
        host=host,
        chains=chains,
        download=_as_int(item.get("download")),
        upload=_as_int(item.get("upload")),
        started=started_str,
        process=process,
    )
