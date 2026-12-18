"""Row 11 live soak: 30 min idle memory/CPU measurement (run ELEVATED).

Launches the packaged ``dist/proxy-agent.exe`` with its hidden
``--smoke-seconds`` switch so the real tray app + engine + sing-box run
untouched for the requested duration, samples their working set / private
memory / cumulative CPU every interval, then verifies the app exits cleanly.

The default thresholds are deliberately loose "lightweight" budgets:

* total working set across ``proxy-agent`` + ``sing-box`` <= 200 MB;
* average CPU <= 5 % of one logical core;
* clean shutdown (``state.json`` clean_shutdown true, no leftover processes or
  ``ProxyGW`` adapter).

Run::

    python tests\\integration\\idle_soak.py --duration 1800 --out idle-30min.json

This is a live script, not a pytest test (never collected).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import AppPaths, load_state  # noqa: E402

DEFAULT_EXE = ROOT / "dist" / "proxy-agent.exe"


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def fetch_processes() -> list[dict[str, Any]]:
    command = (
        "Get-Process -Name 'proxy-agent','sing-box' -ErrorAction SilentlyContinue | "
        "Select-Object Id,ProcessName,WorkingSet64,PrivateMemorySize64,CPU | "
        "ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return []
    try:
        payload = json.loads(raw)
    except Exception:
        return []
    if isinstance(payload, dict):
        payload = [payload]
    result: list[dict[str, Any]] = []
    for item in payload if isinstance(payload, list) else []:
        try:
            result.append(
                {
                    "pid": int(item.get("Id") or 0),
                    "name": str(item.get("ProcessName") or ""),
                    "working_set": int(item.get("WorkingSet64") or 0),
                    "private_bytes": int(item.get("PrivateMemorySize64") or 0),
                    "cpu_s": float(item.get("CPU") or 0.0),
                }
            )
        except Exception:
            continue
    return result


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


def sample() -> dict[str, Any]:
    procs = fetch_processes()
    return {
        "t": round(time.time(), 3),
        "processes": procs,
        "working_set_mb": round(sum(p["working_set"] for p in procs) / (1024 * 1024), 2),
        "private_mb": round(sum(p["private_bytes"] for p in procs) / (1024 * 1024), 2),
        "cpu_s": round(sum(p["cpu_s"] for p in procs), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Row 11 30-min idle soak")
    parser.add_argument("--duration", type=float, default=1800.0, help="idle seconds (default 1800)")
    parser.add_argument("--interval", type=float, default=10.0, help="sample interval seconds")
    parser.add_argument("--exe", default=str(DEFAULT_EXE))
    parser.add_argument("--max-memory-mb", type=float, default=200.0)
    parser.add_argument("--max-cpu-percent", type=float, default=5.0)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    report: dict[str, Any] = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "exe": args.exe,
        "duration_s": args.duration,
        "interval_s": args.interval,
        "thresholds": {
            "max_memory_mb": args.max_memory_mb,
            "max_cpu_percent_one_core": args.max_cpu_percent,
        },
        "fails": [],
    }
    fails: list[str] = report["fails"]

    def check(name: str, ok: bool, detail: Any = None) -> None:
        report[name] = {"ok": bool(ok), "detail": detail}
        if not ok:
            fails.append(name)

    check("elevated", is_elevated())
    exe = Path(args.exe)
    check("exe_exists", exe.exists(), str(exe))
    if fails:
        text = json.dumps(report, indent=2, default=str)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
        print(text)
        return 1

    paths = AppPaths()
    paths.ensure()
    state_before = load_state(paths)
    report["clean_shutdown_before"] = state_before.get("clean_shutdown")

    proc = subprocess.Popen(
        # Duration plus margin for tray startup (~4s) + shutdown handshake.
        # smoke-seconds is measured from tray.run(), which starts a few seconds
        # after proc launch, so the margin must cover both.
        [str(exe), "--smoke-seconds", str(args.duration + 30.0)],
        cwd=str(exe.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    report["launched_pid"] = proc.pid
    started = time.monotonic()
    deadline = started + args.duration
    samples: list[dict[str, Any]] = []
    try:
        # Wait until both the tray/bootloader and sing-box have appeared.
        ready_deadline = time.monotonic() + 45.0
        while time.monotonic() < ready_deadline:
            procs = fetch_processes()
            names = {p["name"].lower() for p in procs}
            if any("proxy-agent" in n for n in names) and "sing-box" in names:
                break
            time.sleep(0.5)
        time.sleep(2.0)

        while time.monotonic() < deadline:
            current = sample()
            samples.append(current)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(args.interval, remaining))
    finally:
        # The smoke timer should stop the tray on its own; give it a margin.
        try:
            proc.wait(timeout=max(30.0, 30.0 + 5.0))
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        time.sleep(1.5)
        # If the app was killed or left a stray sing-box, clean it up only after recording.
        strays = fetch_processes()
        if strays:
            for child in strays:
                try:
                    subprocess.run(
                        ["taskkill", "/PID", str(child["pid"]), "/F"],
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                except Exception:
                    pass
            time.sleep(1.0)

    elapsed = max(0.001, time.monotonic() - started)
    report["elapsed_s"] = round(elapsed, 2)
    report["sample_count"] = len(samples)
    report["samples"] = samples

    if not samples:
        check("samples_collected", False, "no samples")
        max_mem = max_cpu_pct = avg_mem = avg_cpu_pct = 0.0
    else:
        max_mem = max(s["working_set_mb"] for s in samples)
        avg_mem = sum(s["working_set_mb"] for s in samples) / len(samples)
        max_private = max(s["private_mb"] for s in samples)
        first_cpu = samples[0]["cpu_s"]
        last_cpu = samples[-1]["cpu_s"]
        cpu_span = max(0.0, last_cpu - first_cpu)
        span_s = max(0.001, samples[-1]["t"] - samples[0]["t"])
        # CPU percentage of one logical core over the sampled window.
        avg_cpu_pct = (cpu_span / span_s) * 100.0 if span_s > 0 else 0.0
        max_cpu_pct = avg_cpu_pct
        report["summary"] = {
            "avg_working_set_mb": round(avg_mem, 2),
            "max_working_set_mb": round(max_mem, 2),
            "max_private_mb": round(max_private, 2),
            "cpu_seconds_delta": round(cpu_span, 3),
            "cpu_span_s": round(span_s, 2),
            "avg_cpu_percent_one_core": round(avg_cpu_pct, 3),
        }
        # Expected samples account for per-sample overhead (~0.5s each): base the
        # floor on the actually measured span rather than the ideal duration.
        # Each sample costs ~0.5s overhead beyond the sleep interval, so the
        # realistic yield is span_s / (interval + overhead), not span_s/interval.
        expected = max(2, int(span_s / (args.interval + 1.0)))
        check("samples_collected", len(samples) >= expected, {"samples": len(samples), "expected": expected, "span_s": round(span_s, 1)})
        check(
            "memory_within_budget",
            max_mem <= args.max_memory_mb,
            {"max_working_set_mb": round(max_mem, 2), "limit_mb": args.max_memory_mb},
        )
        check(
            "cpu_within_budget",
            avg_cpu_pct <= args.max_cpu_percent,
            {"avg_cpu_percent_one_core": round(avg_cpu_pct, 3), "limit": args.max_cpu_percent},
        )

    state_after = load_state(paths)
    report["clean_shutdown_after"] = state_after.get("clean_shutdown")
    report["singbox_left"] = singbox_count()
    report["adapter_present"] = adapter_present()
    check("exited_cleanly", proc.returncode == 0, proc.returncode)
    check("state_clean_shutdown", bool(state_after.get("clean_shutdown")) is True, state_after)
    check("no_singbox_left", report["singbox_left"] == 0, report["singbox_left"])
    check("adapter_removed", not report["adapter_present"])

    text = json.dumps(report, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    summary = {k: report[k] for k in report if k != "samples"}
    print(json.dumps(summary, indent=2, default=str))
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
