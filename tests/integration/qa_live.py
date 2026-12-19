"""Lane F live QA matrix harness (run ELEVATED on Windows).

Automates the live rows that need the real TUN + VM + Campus-WiFi network:

* row 1  - an unblocked site stays on ``chains: ["direct"]``;
* row 2/3 - a fresh blocked host fails once, is learned, then loads via
  ``chains: ["vm"]``; an already-learned host loads immediately via ``vm``;
* row 4 (automated portion) - Steam store loads via the VM while Steam CDN
  hosts keep ``chains: ["direct"]`` (real Steam client login/download stays a
  manual check);
* row 8  - blocking the VM IP in Windows Firewall makes the engine state
  ``vm-down`` (the tray's red icon) while unblocked sites still work direct;
  removing the block restores VM health and blocked-host access;
* row 10 - a hand-corrupted profile in a scratch data root is quarantined and
  the engine starts normally without touching the real profile.

Rows 5/6/7 (second network / same-subnet isolation), row 9 (cold reboot),
row 11 (30 min idle soak) and the real Steam/browser checks are manual or
covered by separate scripts; see ``tests/integration/README.md``.

This script talks to the real network, so it is deliberately NOT named
``test_*.py`` and is never collected by pytest.

Run::

    python tests\\integration\\qa_live.py --out qa-live.json
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import (  # noqa: E402
    AppPaths,
    DpapiProtector,
    load_prefs,
    load_secrets,
    load_state,
    setup_logging,
)
from core.store import Store  # noqa: E402
from main import build_engine  # noqa: E402

BLOCKED_FRESH = "store.steampowered.com"
BLOCKED_LEARNED = "steamcommunity.com"
DIRECT_HOST = "example.com"
CDN_URLS = (
    "https://cdn.akamai.steamstatic.com/steam/apps/440/header.jpg",
    "https://steamcdn-a.akamaihd.net/steam/apps/440/header.jpg",
)
FIREWALL_RULE = "ProxyGateway-QA-VMBlock"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


def curl(args: list[str], timeout: float = 25.0) -> dict[str, Any]:
    """Run ``curl.exe`` with a bounded timeout and return rc/out/err."""

    try:
        proc = subprocess.run(
            ["curl.exe", "-sS", "--noproxy", "*", "--max-time", str(int(timeout)), *args],
            capture_output=True,
            text=True,
            timeout=timeout + 5,
            check=False,
        )
        return {"rc": proc.returncode, "out": (proc.stdout or "").strip(), "err": (proc.stderr or "").strip()[:300]}
    except Exception as exc:  # pragma: no cover - live only
        return {"rc": -1, "out": "", "err": f"error: {exc}"}


def curl_http(url: str, *, timeout: float = 20.0) -> dict[str, Any]:
    result = curl(
        [
            "-o",
            "NUL",
            "-w",
            "%{http_code} %{time_total} %{remote_ip}",
            url,
        ],
        timeout=timeout,
    )
    code = 0
    elapsed = 0.0
    remote = ""
    parts = result.get("out", "").split()
    if parts:
        try:
            code = int(parts[0])
        except ValueError:
            code = 0
    if len(parts) > 1:
        try:
            elapsed = float(parts[1])
        except ValueError:
            elapsed = 0.0
    if len(parts) > 2:
        remote = parts[2]
    result.update({"code": code, "time": elapsed, "remote_ip": remote})
    return result


def curl_in_background(url: str, *, rate: str = "5k", max_time: int = 25) -> subprocess.Popen[bytes]:
    """Start a paced request so its Clash connection stays observable."""

    return subprocess.Popen(
        [
            "curl.exe",
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            str(max_time),
            "--limit-rate",
            rate,
            "-o",
            "NUL",
            url,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop_process(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def fetch_connections(clash_port: int, secret: str, timeout: float = 2.0) -> list[dict[str, Any]]:
    import urllib.request

    request = urllib.request.Request(
        f"http://127.0.0.1:{clash_port}/connections",
        headers={"Authorization": f"Bearer {secret}"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.load(response)
    connections = payload.get("connections") if isinstance(payload, dict) else None
    return [item for item in (connections or []) if isinstance(item, dict)]


def norm_host(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    if host.endswith(":443"):
        host = host[:-4]
    return host or None


def find_connection(host: str, clash_port: int, secret: str, *, timeout: float = 8.0) -> dict[str, Any] | None:
    wanted = host.lower().rstrip(".")
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            for item in fetch_connections(clash_port, secret):
                metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
                candidates = (
                    metadata.get("host"),
                    metadata.get("sniffHost"),
                    metadata.get("destinationIP"),
                )
                if any(norm_host(value) == wanted for value in candidates):
                    return item
        except Exception:
            pass
        time.sleep(0.1)
    return None


def connection_for_url(url: str, clash_port: int, secret: str, *, timeout: float = 10.0) -> dict[str, Any] | None:
    """Pace a request to ``url`` and return its live Clash connection entry."""

    proc = curl_in_background(url)
    try:
        parsed_host = url.split("://", 1)[-1].split("/", 1)[0]
        return find_connection(parsed_host, clash_port, secret, timeout=timeout)
    finally:
        stop_process(proc)


def chains_for(connection: dict[str, Any] | None) -> list[str]:
    if not connection:
        return []
    raw = connection.get("chains")
    return [str(item) for item in raw] if isinstance(raw, list) else []


def wait_for_engine(engine: Any, *, timeout: float = 70.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    last: dict[str, Any] = {}
    while time.time() < deadline:
        last = engine.diagnostics()
        if (
            engine.current_network() is not None
            and last.get("controller_started")
            and last.get("sing_box_state") == "running"
        ):
            return last
        time.sleep(0.5)
    raise TimeoutError(f"engine did not become ready: {last}")


def wait_until(predicate: Any, *, timeout: float, interval: float = 0.5) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except Exception:
            pass
        time.sleep(interval)
    return False


def wait_for_record(paths: AppPaths, net: Any, host: str, *, timeout: float = 60.0) -> dict[str, Any] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            profile = Store(paths.root).load(net)
            record = profile.domains.get(host)
            if record is not None and record.blocked:
                return {
                    "blocked": record.blocked,
                    "method": record.method,
                    "confidence": record.confidence,
                    "direct_fail": record.direct_fail,
                    "proxy_ok": record.proxy_ok,
                    "last_checked": record.last_checked,
                }
        except Exception:
            pass
        time.sleep(0.5)
    return None


def rules_domains(path: Path) -> list[str]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    domains: list[str] = []
    if isinstance(payload, dict):
        for rule in payload.get("rules", []):
            if isinstance(rule, dict):
                domains.extend(str(item) for item in rule.get("domain_suffix", []))
    return domains


def tcp_reachable(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def firewall_add_block(remote_ip: str) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={FIREWALL_RULE}",
            "dir=out",
            "action=block",
            f"remoteip={remote_ip}",
            "enable=yes",
            "profile=any",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[:400]


def firewall_remove_block() -> None:
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception:
        pass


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


# ---------------------------------------------------------------------------
# Row groups
# ---------------------------------------------------------------------------


def run_main_rows(report: dict[str, Any], check: Any) -> None:
    paths = AppPaths()
    paths.ensure()
    setup_logging(paths, "agent")
    logging.getLogger("proxy_gateway").setLevel(logging.INFO)

    home_profile = paths.networks_dir / "84448d3ff901.json"
    home_before = sha256_file(home_profile)
    report["home_profile_sha256_before"] = home_before

    secrets = load_secrets(paths, DpapiProtector())
    server_ip = str(secrets["ip"])
    clash_secret = str(secrets.get("clash_secret") or "")
    if not clash_secret:
        raise RuntimeError("clash_secret missing from secrets.json")
    clash_port = int(load_prefs(paths).clash_port)

    engine = build_engine(paths, secrets=secrets)
    try:
        engine.start()
        if engine.state == "paused":
            engine.resume()
        diag = wait_for_engine(engine)
        # Let the health probe and observer settle after startup.
        time.sleep(2.0)
        diag = engine.diagnostics()
        net = engine.current_network()
        if net is None:
            raise RuntimeError("no network detected")
        key = net.key
        report["network"] = {
            "key": key,
            "label": net.ssid or net.kind,
            "subnet": net.subnet,
            "gateway_mac": net.gateway_mac,
        }
        check("row_live_network_detected", net.ssid == "Campus-WiFi", report["network"])
        check("row_live_tun_up", adapter_present(), diag.get("sing_box_state"))
        check(
            "row_live_controller_running",
            diag.get("controller_started") is True and diag.get("sing_box_state") == "running",
            diag.get("sing_box_state"),
        )

        # -- Row 1: unblocked site stays direct ---------------------------
        row1_http = curl_http(f"https://{DIRECT_HOST}/", timeout=15.0)
        row1_conn = connection_for_url(f"https://{DIRECT_HOST}/", clash_port, clash_secret)
        row1_chains = chains_for(row1_conn)
        report["row1"] = {"http": row1_http, "chains": row1_chains}
        check("row1_unblocked_loads", row1_http["rc"] == 0 and 200 <= row1_http["code"] < 400, row1_http)
        check("row1_unblocked_chains_direct", row1_chains == ["direct"], row1_chains)

        # -- Row 2/3: learned blocked host loads via vm -------------------
        row2_http = curl_http(f"https://{BLOCKED_LEARNED}/", timeout=20.0)
        row2_conn = connection_for_url(f"https://{BLOCKED_LEARNED}/", clash_port, clash_secret)
        row2_chains = chains_for(row2_conn)
        report["row2_learned_host"] = {"http": row2_http, "chains": row2_chains}
        check(
            "row2_learned_host_loads",
            row2_http["rc"] == 0 and 200 <= row2_http["code"] < 400,
            row2_http,
        )
        check("row2_learned_host_chains_vm", row2_chains == ["vm"], row2_chains)

        # -- Row 2/3 fresh blocked host: first visit fails, retry works ---
        before_profile = Store(paths.root).load(net)
        report["row3_fresh_host"] = {
            "host": BLOCKED_FRESH,
            "preexisting": BLOCKED_FRESH in before_profile.domains,
        }
        if BLOCKED_FRESH not in before_profile.domains:
            first = curl_http(f"https://{BLOCKED_FRESH}/", timeout=15.0)
            report["row3_fresh_host"]["first_direct"] = first
            check("row3_first_visit_fails", first["rc"] != 0, first)
            record = wait_for_record(paths, net, BLOCKED_FRESH, timeout=60.0)
            report["row3_fresh_host"]["record"] = record
            check("row3_host_learned", record is not None, record)
            if record is not None:
                check("row3_method_sni_drop", record.get("method") == "sni-drop", record.get("method"))
                check("row3_proxy_ok", int(record.get("proxy_ok") or 0) >= 1, record.get("proxy_ok"))
            check(
                "row3_engine_running_after_learn",
                wait_until(
                    lambda: engine.diagnostics().get("controller_started") is True
                    and engine.diagnostics().get("sing_box_state") == "running",
                    timeout=20.0,
                ),
                engine.diagnostics().get("sing_box_state"),
            )
            time.sleep(1.0)
        else:
            report["row3_fresh_host"]["note"] = "already learned; fresh-first-failure covered by G4 evidence"

        rules_path = paths.rules_dir / f"{key}.json"
        domains = rules_domains(rules_path)
        report["row3_fresh_host"]["rules_domains"] = domains
        check("row3_rules_contain_host", BLOCKED_FRESH in domains, domains)

        retry = curl_http(f"https://{BLOCKED_FRESH}/", timeout=20.0)
        retry_conn = connection_for_url(f"https://{BLOCKED_FRESH}/", clash_port, clash_secret)
        retry_chains = chains_for(retry_conn)
        report["row3_fresh_host"]["retry"] = {"http": retry, "chains": retry_chains}
        check("row3_retry_loads", retry["rc"] == 0 and 200 <= retry["code"] < 400, retry)
        check("row3_retry_chains_vm", retry_chains == ["vm"], retry_chains)

        # -- Row 4 (automated portion): Steam CDN stays direct ------------
        row4: dict[str, Any] = {"store_via_vm": report["row3_fresh_host"].get("retry"), "cdn": []}
        for url in CDN_URLS:
            http = curl_http(url, timeout=20.0)
            conn = connection_for_url(url, clash_port, clash_secret)
            chains = chains_for(conn)
            entry = {"url": url, "http": http, "chains": chains}
            row4["cdn"].append(entry)
            check(
                f"row4_cdn_ok_{url.split('://', 1)[1].split('/', 1)[0]}",
                http["rc"] == 0 and 200 <= http["code"] < 500,
                http,
            )
            check(
                f"row4_cdn_direct_{url.split('://', 1)[1].split('/', 1)[0]}",
                chains == ["direct"],
                chains,
            )
        report["row4"] = row4

        # -- Row 8: VM blocked -> vm-down, direct internet unaffected -----
        firewall_remove_block()
        added, add_detail = firewall_add_block(server_ip)
        report["row8"] = {"firewall_added": added, "add_detail": add_detail}
        try:
            check("row8_firewall_rule_added", added, add_detail)
            if added:
                blocked = wait_until(lambda: not tcp_reachable(server_ip, 443, timeout=1.5), timeout=8.0)
                report["row8"]["vm_blocked"] = blocked
                check("row8_vm_unreachable", blocked)

                state_down = wait_until(lambda: engine.state == "vm-down", timeout=20.0, interval=0.5)
                diag_down = engine.diagnostics()
                report["row8"]["state"] = engine.state
                report["row8"]["diagnostics"] = {
                    "state": diag_down.get("state"),
                    "vm_reachable": diag_down.get("vm_reachable"),
                    "vm_rtt_ms": diag_down.get("vm_rtt_ms"),
                }
                check("row8_state_vm_down", state_down and engine.state == "vm-down", engine.state)
                try:
                    from ui.tray import STATE_COLORS, icon_color

                    color = icon_color(engine.state)
                    report["row8"]["tray_color"] = color
                    check("row8_tray_vm_down_color", color == STATE_COLORS["vm-down"], color)
                except Exception as exc:  # pragma: no cover - live only
                    report["row8"]["tray_error"] = str(exc)
                    check("row8_tray_vm_down_color", False, str(exc))

                direct_while_down = curl_http(f"https://{DIRECT_HOST}/", timeout=15.0)
                direct_conn_down = connection_for_url(
                    f"https://{DIRECT_HOST}/", clash_port, clash_secret
                )
                direct_chains_down = chains_for(direct_conn_down)
                report["row8"]["direct_while_down"] = {
                    "http": direct_while_down,
                    "chains": direct_chains_down,
                }
                check(
                    "row8_unblocked_still_works",
                    direct_while_down["rc"] == 0 and 200 <= direct_while_down["code"] < 400,
                    direct_while_down,
                )
                check(
                    "row8_unblocked_still_direct",
                    direct_chains_down == ["direct"],
                    direct_chains_down,
                )
        finally:
            firewall_remove_block()

        if added:
            recovered = wait_until(lambda: tcp_reachable(server_ip, 443, timeout=1.5), timeout=10.0)
            report["row8"]["vm_reachable_after_unblock"] = recovered
            check("row8_vm_reachable_after_unblock", recovered)
            state_up = wait_until(
                lambda: engine.state != "vm-down" and bool(engine.diagnostics().get("vm_reachable")),
                timeout=20.0,
                interval=0.5,
            )
            report["row8"]["state_after_unblock"] = engine.state
            report["row8"]["health_after_unblock"] = engine.diagnostics().get("vm_reachable")
            check("row8_state_recovers", state_up, engine.state)
            recovered_http = curl_http(f"https://{BLOCKED_LEARNED}/", timeout=20.0)
            report["row8"]["blocked_after_recovery"] = recovered_http
            check(
                "row8_blocked_works_after_recovery",
                recovered_http["rc"] == 0 and 200 <= recovered_http["code"] < 400,
                recovered_http,
            )

        report["home_profile_sha256_after"] = sha256_file(home_profile)
        check(
            "r3_home_profile_untouched",
            report["home_profile_sha256_after"] == home_before,
            {"before": home_before, "after": report["home_profile_sha256_after"]},
        )
    finally:
        firewall_remove_block()
        try:
            engine.shutdown()
        except Exception:
            logging.getLogger("proxy_gateway").exception("engine shutdown failed")
        time.sleep(1.5)

    state_json = load_state(paths)
    report["row_clean_shutdown"] = {
        "engine_state": engine.state,
        "controller_state": getattr(engine._controller, "state", None),
        "clean_shutdown": state_json.get("clean_shutdown"),
        "singbox_left": singbox_count(),
        "adapter_present": adapter_present(),
    }
    check(
        "row_clean_shutdown_clean_flag",
        bool(report["row_clean_shutdown"]["clean_shutdown"]) is True,
        report["row_clean_shutdown"],
    )
    check(
        "row_clean_shutdown_controller_stopped",
        report["row_clean_shutdown"]["controller_state"] == "stopped",
        report["row_clean_shutdown"]["controller_state"],
    )
    check("row_clean_shutdown_no_singbox", report["row_clean_shutdown"]["singbox_left"] == 0)
    check("row_clean_shutdown_adapter_removed", not report["row_clean_shutdown"]["adapter_present"])


def run_corrupt_profile_row(report: dict[str, Any], check: Any) -> None:
    """Row 10 in an isolated scratch root (never touches the real profiles)."""

    real_paths = AppPaths()
    real_paths.ensure()
    # Keep the copied DPAPI secrets outside the repo tree and always delete it.
    scratch = Path(tempfile.gettempdir()) / "opencode" / "qa" / "scratch_corrupt"
    if scratch.exists():
        shutil.rmtree(scratch, ignore_errors=True)
    paths = AppPaths(scratch)
    paths.ensure()
    try:
        # DPAPI secrets are machine/user-bound, so a copy decrypts in the same session.
        shutil.copy2(real_paths.secrets_json, paths.secrets_json)
        for name in ("config.json",):
            src = real_paths.root / name
            if src.exists():
                shutil.copy2(src, paths.root / name)

        # Use the current network key so the engine loads this profile on startup.
        net_key = (report.get("network") or {}).get("key")
        if not net_key:
            raise RuntimeError("no network key from the main QA rows")
        key = str(net_key)
        corrupt_path = paths.networks_dir / f"{key}.json"
        corrupt_bytes = "{ this is not valid json — QA row 10"
        corrupt_path.write_text(corrupt_bytes, encoding="utf-8")

        engine = build_engine(paths)
        try:
            engine.start()
            diag = wait_for_engine(engine, timeout=70.0)
            current = engine.current_network()
            if current is None:
                raise RuntimeError("scratch engine detected no network")
            quarantined = sorted(paths.corrupt_dir.glob(f"{key}-*.json"))
            replacement_domains = sorted(Store(paths.root).load(current).domains)
            report["row10"] = {
                "root": str(paths.root),
                "network_key": key,
                "state": engine.state,
                "sing_box_state": diag.get("sing_box_state"),
                "quarantined": [p.name for p in quarantined],
                "quarantine_matches": [
                    p.read_text(encoding="utf-8", errors="replace") == corrupt_bytes for p in quarantined
                ],
                "replacement_domains": replacement_domains,
            }
            check("row10_corrupt_quarantined", len(quarantined) == 1, [p.name for p in quarantined])
            if quarantined:
                check(
                    "row10_quarantine_bytes_preserved",
                    quarantined[0].read_text(encoding="utf-8", errors="replace") == corrupt_bytes,
                )
            check(
                "row10_engine_no_crash",
                engine.state != "error" and diag.get("sing_box_state") == "running",
                {"state": engine.state, "sing_box_state": diag.get("sing_box_state")},
            )
            check(
                "row10_blank_replacement_profile",
                replacement_domains == [],
                replacement_domains,
            )
        finally:
            try:
                engine.shutdown()
            except Exception:
                logging.getLogger("proxy_gateway").exception("scratch engine shutdown failed")
            time.sleep(1.0)
    finally:
        # Do not leave DPAPI secrets or scratch evidence behind in the repo tree.
        shutil.rmtree(scratch, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live QA matrix harness (rows 1-4, 8, 10)")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    report: dict[str, Any] = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    fails: list[str] = []

    def check(name: str, ok: bool, detail: Any = None) -> None:
        report[name] = {"ok": bool(ok), "detail": detail}
        if not ok:
            fails.append(name)

    check("elevated", is_elevated())
    if not is_elevated():
        report["fails"] = fails
        print(json.dumps(report, indent=2, default=str))
        return 1

    try:
        run_main_rows(report, check)
    except Exception as exc:  # pragma: no cover - live only
        report["main_rows_exception"] = repr(exc)
        fails.append("main_rows_exception")
    try:
        run_corrupt_profile_row(report, check)
    except Exception as exc:  # pragma: no cover - live only
        report["row10_exception"] = repr(exc)
        fails.append("row10_exception")

    report["fails"] = fails
    text = json.dumps(report, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
