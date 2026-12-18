"""Live Gate G4 check on a filtered network (run ELEVATED on Windows).

This is the end-to-end learning check that the home network cannot provide:

  1. detect the current network and start sing-box (TUN + Reality);
  2. make a *real direct* HTTPS request to a blocked host from a non-agent
     process (``curl.exe``) and let it fail/hang;
  3. wait for the observer to learn the host after the failed connection closes;
  4. verify the per-network record has ``blocked: true`` and the expected
     method (default ``sni-drop``), and that ``rules/<key>.json`` contains it;
  5. make a second request and verify the Clash API reports ``chains: ["vm"]``;
  6. make a request to an unblocked host and verify ``chains: ["direct"]``.

The learned host is intentionally left in the profile as evidence.  Use
``--cleanup`` to forget it after the report is written.

Run::

    python tools/g4_check.py
    python tools/g4_check.py --host steamcommunity.com --out g4-report.json
    python tools/g4_check.py --cleanup

Exit code 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import AppPaths, DpapiProtector, load_secrets, setup_logging  # noqa: E402
from core.store import Store  # noqa: E402
from main import build_engine  # noqa: E402

DEFAULT_HOST = "steamcommunity.com"
DIRECT_HOST = "example.com"
VM_IP = "203.0.113.10"


def _norm_host(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    if not host:
        return None
    if host.endswith(":443"):
        host = host[:-4]
    return host or None


def fetch_connections(clash_port: int, secret: str, timeout: float = 2.0) -> list[dict]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{clash_port}/connections",
        headers={"Authorization": f"Bearer {secret}"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.load(response)
    connections = payload.get("connections") if isinstance(payload, dict) else None
    return [item for item in (connections or []) if isinstance(item, dict)]


def find_connection(host: str, clash_port: int, secret: str, *, timeout: float = 6.0) -> dict | None:
    """Poll ``/connections`` until a connection for ``host`` appears."""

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
                if any(_norm_host(value) == wanted for value in candidates):
                    return item
        except Exception:
            pass
        time.sleep(0.15)
    return None


def chains_for(connection: dict | None) -> list[str]:
    if not connection:
        return []
    raw = connection.get("chains")
    return [str(item) for item in raw] if isinstance(raw, list) else []


def curl(args: list[str], timeout: float = 30.0) -> tuple[int, str]:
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


def curl_in_background(host: str, *, rate: str = "5k", max_time: int = 25) -> subprocess.Popen:
    """Start a slow-enough request so the connection stays visible to Clash API."""

    return subprocess.Popen(
        [
            "curl.exe",
            "-sS",
            "--max-time",
            str(max_time),
            "--limit-rate",
            rate,
            "-o",
            "NUL",
            f"https://{host}/",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_for_engine(engine, *, timeout: float = 70.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        diag = engine.diagnostics()
        if (
            engine.current_network() is not None
            and diag.get("controller_started")
            and diag.get("sing_box_state") == "running"
        ):
            return
        time.sleep(0.5)
    raise TimeoutError("engine did not detect the network and start sing-box")


def wait_for_record(paths: AppPaths, net, host: str, *, timeout: float = 35.0) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            # A fresh Store each poll avoids a stale cache from an earlier load.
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


def wait_until_running(engine, *, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        diag = engine.diagnostics()
        if diag.get("controller_started") and diag.get("sing_box_state") == "running":
            return True
        time.sleep(0.3)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Gate G4 learning check")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"blocked host (default: {DEFAULT_HOST})")
    parser.add_argument("--direct-host", default=DIRECT_HOST, help=f"unblocked control host (default: {DIRECT_HOST})")
    parser.add_argument("--out", default=None, help="write the JSON report here")
    parser.add_argument("--cleanup", action="store_true", help="forget the test host after reporting")
    parser.add_argument("--direct-timeout", type=int, default=8, help="first direct curl timeout seconds")
    args = parser.parse_args()

    host = args.host.strip().lower().rstrip(".")
    paths = AppPaths()
    paths.ensure()
    setup_logging(paths, "agent")
    logging.getLogger("proxy_gateway").setLevel(logging.INFO)

    report: dict[str, object] = {"root": str(paths.root), "host": host}
    fails: list[str] = []

    def check(name: str, ok: bool, detail: object = None) -> None:
        report[name] = {"ok": bool(ok), "detail": detail}
        if not ok:
            fails.append(name)

    engine = build_engine(paths)
    try:
        engine.start()
        if engine.state == "paused":
            engine.resume()
        wait_for_engine(engine)
        net = engine.current_network()
        assert net is not None
        key = net.key
        report["network"] = {
            "key": key,
            "label": net.ssid or net.kind,
            "subnet": net.subnet,
            "gateway_mac": net.gateway_mac,
        }
        check("network_detected", True, key)

        secrets = load_secrets(paths, DpapiProtector())
        clash_secret = secrets.get("clash_secret")
        if not isinstance(clash_secret, str) or not clash_secret:
            raise RuntimeError("clash_secret missing from secrets.json")
        clash_port = 9090
        try:
            from core.config import load_prefs

            clash_port = load_prefs(paths).clash_port
        except Exception:
            pass

        # 1) Make sure this host starts out unlearned in this network profile.
        profile = Store(paths.root).load(net)
        preexisting = host in profile.domains
        report["preexisting_record"] = preexisting
        check("fresh_profile_for_host", not preexisting, preexisting)

        # 2) Direct request from curl (not the agent process) should fail/hang.
        rc, out = curl([f"https://{host}/"], timeout=float(args.direct_timeout))
        report["first_direct"] = {"rc": rc, "output": out[:300]}
        check("first_direct_fails", rc != 0, {"rc": rc, "output": out[:300]})

        # 3) Wait for observer -> probe -> record -> rules -> reload.
        record = wait_for_record(paths, net, host)
        report["record"] = record
        check("host_learned", record is not None, record)
        if record is not None:
            check("record_blocked", record.get("blocked") is True, record)
            check("record_method_sni_drop", record.get("method") == "sni-drop", record.get("method"))
            check("record_proxy_ok", int(record.get("proxy_ok") or 0) >= 1, record.get("proxy_ok"))

        # 4) The generated rule set must contain the host.
        rules_path = paths.rules_dir / f"{key}.json"
        rules_payload: object = None
        try:
            rules_payload = json.loads(rules_path.read_text(encoding="utf-8"))
        except Exception as exc:
            report["rules_error"] = str(exc)
        domains: list[str] = []
        if isinstance(rules_payload, dict):
            for rule in rules_payload.get("rules", []):
                if isinstance(rule, dict):
                    domains.extend(str(item) for item in rule.get("domain_suffix", []))
        report["rules_path"] = str(rules_path)
        report["rules_domains"] = domains
        check("rules_contain_host", host in domains, domains)

        # 5) Wait for the restart/reload to finish, then verify routing via Clash.
        check("controller_running_after_learn", wait_until_running(engine), engine.diagnostics().get("sing_box_state"))
        time.sleep(0.5)
        proc = curl_in_background(host)
        try:
            connection = find_connection(host, clash_port, clash_secret, timeout=8.0)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        blocked_chains = chains_for(connection)
        report["blocked_chains"] = blocked_chains
        check("blocked_request_uses_vm", blocked_chains == ["vm"], blocked_chains)

        # 6) An unblocked control host must stay direct.
        proc = curl_in_background(args.direct_host)
        try:
            direct_connection = find_connection(args.direct_host, clash_port, clash_secret, timeout=8.0)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        direct_chains = chains_for(direct_connection)
        report["direct_chains"] = direct_chains
        check("unblocked_request_uses_direct", direct_chains == ["direct"], direct_chains)

        # 7) Cleanup only when explicitly requested; evidence remains by default.
        if args.cleanup:
            cleanup_store = Store(paths.root)
            cleanup_store.forget(key, host)
            cleanup_store.remove_whitelist(key, host)
            engine.reload_rules()
            time.sleep(2.0)
            after = Store(paths.root).load(net)
            check("cleanup_removed", host not in after.domains, sorted(after.domains))
    finally:
        try:
            engine.shutdown()
        except Exception:
            logging.getLogger("proxy_gateway").exception("engine shutdown failed")
        time.sleep(1.0)

    report["diagnostics_after"] = engine.diagnostics()
    report["fails"] = fails
    text = json.dumps(report, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
