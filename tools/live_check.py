"""Live end-to-end TUN/router check for Proxy Gateway (run ELEVATED on Windows).

Exercises the real engine against the real bundled sing-box (TUN + Reality) and
the already-imported DPAPI secrets in ``%LOCALAPPDATA%\\ProxyGateway``.

Checks, on whichever network is currently connected:
  1. engine detects the network, starts sing-box, Clash API answers;
  2. TUN adapter ``ProxyGW`` exists;
  3. ``curl https://ifconfig.me`` through TUN takes the direct path (not the VM);
  4. ``curl -x http://127.0.0.1:1081 https://ifconfig.me`` (agent proxy) exits via the VM;
  5. ``engine.force_proxy("ifconfig.me")`` -> TUN curl exits via the VM (rule set routes it);
  6. ``engine.never_proxy("ifconfig.me")`` -> TUN curl is direct again;
  7. observer tick runs without error and learns nothing on an unfiltered network;
  8. cleanup removes the temporary record; ``shutdown()`` leaves no sing-box.exe and
     removes the TUN adapter; state.json has clean_shutdown true.

Prints a JSON report; exit code 0 only if every check passes.
Run:  python tools/live_check.py [--out report.json]
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import json
import logging
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import AppPaths, DpapiProtector, load_secrets, load_state, setup_logging  # noqa: E402
from core.store import Store  # noqa: E402
from main import build_engine  # noqa: E402

TEST_HOST = "ifconfig.me"


def curl(args: list[str], timeout: float = 25.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["curl.exe", "-sS", "--max-time", str(int(timeout)), *args],
            capture_output=True,
            text=True,
            timeout=timeout + 5,
            check=False,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except Exception as exc:  # pragma: no cover - live only
        return -1, f"error: {exc}"


def adapter_present() -> bool:
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetAdapter -Name 'ProxyGW' -ErrorAction SilentlyContinue | Measure-Object).Count",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return proc.stdout.strip() not in ("", "0")
    except Exception:
        return False


def singbox_count() -> int:
    try:
        proc = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq sing-box.exe", "/NH"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return sum(1 for line in proc.stdout.splitlines() if "sing-box.exe" in line.lower())
    except Exception:
        return -1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    paths = AppPaths()
    paths.ensure()
    setup_logging(paths, "agent")
    logging.getLogger("proxy_gateway").setLevel(logging.INFO)
    vm_ip = str(load_secrets(paths, DpapiProtector())["ip"])

    report: dict[str, object] = {"root": str(paths.root)}
    fails: list[str] = []

    def check(name: str, ok: bool, detail: object = None) -> None:
        report[name] = {"ok": bool(ok), "detail": detail}
        if not ok:
            fails.append(name)

    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin()) if sys.platform == "win32" else False
    check("elevated", elevated)
    if not elevated:
        report["fails"] = fails
        print(json.dumps(report, indent=2, default=str))
        return 1

    home_ip = curl(["https://ifconfig.me"])[1]
    report["home_ip"] = home_ip

    engine = build_engine(paths)
    try:
        engine.start()
        deadline = time.time() + 60.0
        while time.time() < deadline:
            net = engine.current_network()
            diag = engine.diagnostics()
            if net is not None and diag.get("controller_started") and diag.get("sing_box_state") == "running":
                break
            time.sleep(0.5)
        time.sleep(1.5)
        diag = engine.diagnostics()
        report["diagnostics_start"] = diag
        net = engine.current_network()
        check("network_detected", net is not None, diag.get("network_key"))
        check("singbox_running", diag.get("controller_started") is True and diag.get("sing_box_state") == "running", diag.get("sing_box_state"))
        check("tun_adapter", adapter_present())

        # 3) direct through TUN
        rc, out = curl(["https://ifconfig.me"])
        report["tun_direct_ip"] = out
        check("tun_direct_not_vm", rc == 0 and bool(out) and out != vm_ip, {"rc": rc, "ip": out})

        # 4) agent proxy (mixed 1081) forced to vm
        rc, out = curl(["-x", "http://127.0.0.1:1081", "https://ifconfig.me"], timeout=30.0)
        report["agent_proxy_ip"] = out
        check("agent_proxy_exits_vm", rc == 0 and out == vm_ip, {"rc": rc, "ip": out})

        # 5) force_proxy routes TUN traffic for ifconfig.me via vm
        engine.force_proxy(TEST_HOST)
        time.sleep(2.5)
        rc, out = curl(["https://ifconfig.me"], timeout=30.0)
        report["forced_tun_ip"] = out
        check("force_proxy_routes_via_vm", rc == 0 and out == vm_ip, {"rc": rc, "ip": out})

        # 6) never_proxy puts it back on direct
        engine.never_proxy(TEST_HOST)
        time.sleep(2.5)
        rc, out = curl(["https://ifconfig.me"], timeout=30.0)
        report["never_proxy_tun_ip"] = out
        check("never_proxy_routes_direct", rc == 0 and bool(out) and out != vm_ip, {"rc": rc, "ip": out})

        # 7) observer tick on unfiltered network learns nothing
        net = engine.current_network()
        if net is not None:
            observer = engine._get_observer()
            if observer is not None:
                learned = asyncio.run(observer.tick())
                report["observer_tick_learned"] = learned
                check("observer_no_false_learn", learned == [], learned)

        # 8) cleanup temp record (re-read a fresh Store so we see disk state)
        net = engine.current_network()
        if net is not None:
            key = net.key
            cleanup_store = Store(paths.root)
            cleanup_store.forget(key, TEST_HOST)
            cleanup_store.remove_whitelist(key, TEST_HOST)
            engine.reload_rules()
            time.sleep(2.0)
            prof = cleanup_store.load(net)
            check("cleanup_record_removed", TEST_HOST not in prof.domains and TEST_HOST not in prof.whitelist)
            report["profile_domains"] = sorted(prof.domains)
    finally:
        engine.shutdown()
        time.sleep(1.5)

    report["state_json"] = load_state(paths)
    check("clean_shutdown", bool(report["state_json"].get("clean_shutdown")) is True, report["state_json"])
    time.sleep(1.0)
    count = singbox_count()
    report["singbox_left"] = count
    check("no_singbox_left", count == 0, count)
    check("adapter_removed", not adapter_present())

    report["fails"] = fails
    text = json.dumps(report, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
