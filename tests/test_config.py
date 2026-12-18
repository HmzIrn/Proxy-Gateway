"""Tests for core.config: paths, prefs, DPAPI secrets, credentials import, runtime config."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from core.config import (
    AppPaths,
    DpapiProtector,
    Prefs,
    SecretsProtector,
    build_runtime_config,
    import_credentials,
    load_base_config,
    load_prefs,
    load_secrets,
    main as config_main,
    make_config_writer,
    parse_credentials_file,
    save_prefs,
    save_secrets,
    setup_logging,
    summarize_secrets,
    write_runtime_config,
)

# Synthetic credentials only — never real values.
FAKE_UUID = "11111111-2222-4333-8444-555555555555"
FAKE_PUBLIC_KEY = "A" * 43 + "="
FAKE_SHORT_ID = "1a2b3c4d"
FAKE_CLASH_SECRET = "c1a5c0ffee0123456789abcdef012345"
FAKE_SNI = "www.microsoft.com"
FAKE_IP = "203.0.113.10"

CREDENTIALS_TEXT = (
    "\ufeff"
    "# VM credentials — réseau: café (commentaire non-ASCII) ☕\n"
    "\n"
    "protocol=vless\n"
    "transport=tcp\n"
    "flow=xtls-rprx-vision\n"
    "security=reality\n"
    "utls_fingerprint=chrome\n"
    f"ip={FAKE_IP}\n"
    "port=443\n"
    f"uuid={FAKE_UUID}\n"
    f"public_key={FAKE_PUBLIC_KEY}\n"
    f"short_id={FAKE_SHORT_ID}\n"
    f"sni={FAKE_SNI}\n"
    "sing_box_version=1.14.9\n"
)


class FakeProtector(SecretsProtector):
    """Reversible non-DPAPI protector so tests verify encryption is used."""

    PREFIX = b"FAKE1:"

    def __init__(self) -> None:
        self.protect_calls = 0
        self.unprotect_calls = 0

    def protect(self, data: bytes) -> bytes:
        self.protect_calls += 1
        return self.PREFIX + data[::-1]

    def unprotect(self, data: bytes) -> bytes:
        self.unprotect_calls += 1
        if not data.startswith(self.PREFIX):
            raise OSError("not a FakeProtector blob")
        return data[len(self.PREFIX) :][::-1]


@pytest.fixture
def tmp_root():
    base = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-config-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def paths(tmp_root):
    return AppPaths(tmp_root).ensure()


@pytest.fixture
def creds_file(tmp_root):
    path = tmp_root / "credentials.txt"
    path.write_text(CREDENTIALS_TEXT, encoding="utf-8")
    return path


@pytest.fixture
def fake_secrets():
    return {
        "protocol": "vless",
        "transport": "tcp",
        "flow": "xtls-rprx-vision",
        "security": "reality",
        "utls_fingerprint": "chrome",
        "ip": FAKE_IP,
        "port": 443,
        "uuid": FAKE_UUID,
        "public_key": FAKE_PUBLIC_KEY,
        "short_id": FAKE_SHORT_ID,
        "sni": FAKE_SNI,
        "singbox_version": "1.14.9",
        "clash_secret": FAKE_CLASH_SECRET,
    }


# ---------------------------------------------------------------------------
# AppPaths
# ---------------------------------------------------------------------------


def test_app_paths_layout(tmp_root):
    paths = AppPaths(tmp_root)
    assert paths.root == tmp_root
    assert paths.networks_dir == tmp_root / "networks"
    assert paths.rules_dir == tmp_root / "rules"
    assert paths.logs_dir == tmp_root / "logs"
    assert paths.corrupt_dir == tmp_root / "networks" / "corrupt"
    assert paths.config_json == tmp_root / "config.json"
    assert paths.secrets_json == tmp_root / "secrets.json"
    assert paths.state_json == tmp_root / "state.json"
    assert paths.singbox_runtime_json == tmp_root / "sing-box-runtime.json"
    assert paths.log_file("agent") == tmp_root / "logs" / "agent.log"


def test_app_paths_ensure_creates_dirs(tmp_root):
    paths = AppPaths(tmp_root / "nested")
    assert not paths.root.exists()
    paths.ensure()
    for directory in (paths.root, paths.networks_dir, paths.rules_dir, paths.logs_dir):
        assert directory.is_dir()


def test_app_paths_base_config_and_binary_overrides(tmp_root):
    paths = AppPaths(tmp_root)
    assert paths.base_config.name == "config.base.json"
    assert paths.base_config.exists(), "client/config.base.json must exist in repo"
    custom_bin = tmp_root / "custom" / "sing-box.exe"
    custom_paths = AppPaths(tmp_root, binary=custom_bin, base_config=tmp_root / "base.json")
    assert custom_paths.singbox_binary == custom_bin
    assert custom_paths.base_config == tmp_root / "base.json"
    assert custom_paths.wintun_dll == custom_bin.parent / "wintun.dll"


def test_base_config_is_valid_json_with_placeholders():
    raw = Path(__file__).resolve().parent.parent / "client" / "config.base.json"
    template = json.loads(raw.read_text(encoding="utf-8"))
    assert template["route"]["final"] == "direct"
    assert template["inbounds"][0]["type"] == "tun"
    # Sanity: template itself is valid JSON object before substitution.
    assert isinstance(template, dict)


# ---------------------------------------------------------------------------
# Preferences
# ---------------------------------------------------------------------------


def test_prefs_defaults(paths):
    prefs = load_prefs(paths)
    assert prefs == Prefs()
    assert prefs.mixed_port == 1081
    assert prefs.clash_port == 9090
    assert prefs.fail_closed is False
    assert prefs.log_level == "info"


def test_prefs_roundtrip_atomic(paths):
    prefs = Prefs(mixed_port=2081, clash_port=19090, fail_closed=True, log_level="debug")
    save_prefs(paths, prefs)
    assert load_prefs(paths) == prefs
    data = json.loads(paths.config_json.read_text(encoding="utf-8"))
    assert data == {
        "schema": 1,
        "mixed_port": 2081,
        "clash_port": 19090,
        "fail_closed": True,
        "log_level": "debug",
    }
    leftovers = [p for p in paths.root.iterdir() if ".tmp" in p.name]
    assert leftovers == []


def test_prefs_partial_and_invalid_values(paths):
    paths.config_json.write_text(
        json.dumps({"mixed_port": 3081, "clash_port": 99999, "log_level": "warning"}),
        encoding="utf-8",
    )
    prefs = load_prefs(paths)
    assert prefs.mixed_port == 3081
    assert prefs.clash_port == 9090  # out of range -> default
    assert prefs.log_level == "warn"  # 'warning' normalised
    assert prefs.fail_closed is False

    paths.config_json.write_text("{not json", encoding="utf-8")
    assert load_prefs(paths) == Prefs()

    paths.config_json.write_text("[1, 2, 3]", encoding="utf-8")
    assert load_prefs(paths) == Prefs()


# ---------------------------------------------------------------------------
# Secrets (fake protector + real DPAPI smoke)
# ---------------------------------------------------------------------------


def test_secrets_encrypted_at_rest(paths, fake_secrets):
    protector = FakeProtector()
    save_secrets(paths, fake_secrets, protector)
    assert protector.protect_calls == 1
    raw_text = paths.secrets_json.read_text(encoding="utf-8")
    for secret_value in (FAKE_UUID, FAKE_PUBLIC_KEY, FAKE_SHORT_ID, FAKE_CLASH_SECRET, FAKE_IP):
        assert secret_value not in raw_text
    envelope = json.loads(raw_text)
    assert envelope["schema"] == 1
    assert envelope["protector"] == "FakeProtector"
    assert "data" in envelope

    loaded = load_secrets(paths, protector)
    assert loaded == fake_secrets
    assert protector.unprotect_calls == 1


def test_secrets_wrong_protector_or_tampered(paths, fake_secrets):
    save_secrets(paths, fake_secrets, FakeProtector())

    class OtherProtector(FakeProtector):
        PREFIX = b"OTHER:"

    with pytest.raises(OSError):
        load_secrets(paths, OtherProtector())

    paths.secrets_json.write_text('{"schema": 99, "data": "x"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_secrets(paths, FakeProtector())

    with pytest.raises(FileNotFoundError):
        load_secrets(AppPaths(paths.root / "missing"), FakeProtector())


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")
def test_dpapi_roundtrip_and_entropy():
    protector = DpapiProtector()
    blob = protector.protect(b"top secret payload")
    assert b"top secret" not in blob
    assert protector.unprotect(blob) == b"top secret payload"

    other = DpapiProtector(entropy=b"different")
    with pytest.raises(OSError):
        protector.unprotect(other.protect(b"payload"))


# ---------------------------------------------------------------------------
# Credentials import
# ---------------------------------------------------------------------------


def test_parse_credentials_file_handles_bom_and_non_ascii(creds_file):
    creds = parse_credentials_file(creds_file)
    assert creds["ip"] == FAKE_IP
    assert creds["port"] == 443
    assert creds["uuid"] == FAKE_UUID
    assert creds["public_key"] == FAKE_PUBLIC_KEY
    assert creds["short_id"] == FAKE_SHORT_ID
    assert creds["sni"] == FAKE_SNI
    assert creds["flow"] == "xtls-rprx-vision"
    assert creds["utls_fingerprint"] == "chrome"
    assert creds["security"] == "reality"
    assert creds["protocol"] == "vless"
    assert creds["singbox_version"] == "1.14.9"


def test_parse_credentials_missing_key_names_key_not_value(tmp_root):
    path = tmp_root / "credentials.txt"
    path.write_text(f"ip={FAKE_IP}\nport=443\nuuid={FAKE_UUID}\n", encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        parse_credentials_file(path)
    message = str(excinfo.value)
    assert "public_key" in message
    assert FAKE_UUID not in message
    assert FAKE_IP not in message


def test_parse_credentials_bad_port(tmp_root):
    path = tmp_root / "credentials.txt"
    path.write_text(CREDENTIALS_TEXT.replace("port=443", "port=notaport"), encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        parse_credentials_file(path)
    assert "port" in str(excinfo.value)
    assert "notaport" not in str(excinfo.value)


def test_import_credentials_writes_encrypted_secrets(paths, creds_file):
    protector = FakeProtector()
    creds = import_credentials(creds_file, paths, protector)
    assert creds["port"] == 443
    assert len(creds["clash_secret"]) == 32
    assert protector.protect_calls == 1

    stored = load_secrets(paths, protector)
    assert stored["uuid"] == FAKE_UUID
    assert stored["clash_secret"] == creds["clash_secret"]

    raw = paths.secrets_json.read_text(encoding="utf-8")
    for secret_value in (FAKE_UUID, FAKE_PUBLIC_KEY, FAKE_SHORT_ID, creds["clash_secret"]):
        assert secret_value not in raw


def test_summarize_secrets_omits_secret_values(fake_secrets):
    summary = summarize_secrets(fake_secrets)
    text = json.dumps(summary)
    assert summary["ip"] == FAKE_IP
    assert summary["port"] == 443
    assert summary["sni"] == FAKE_SNI
    assert summary["has_uuid"] is True
    assert summary["has_public_key"] is True
    assert summary["has_short_id"] is True
    assert summary["has_clash_secret"] is True
    assert FAKE_UUID not in text
    assert FAKE_PUBLIC_KEY not in text
    assert FAKE_SHORT_ID not in text
    assert FAKE_CLASH_SECRET not in text


# ---------------------------------------------------------------------------
# Runtime config builder
# ---------------------------------------------------------------------------

NET_KEY = "dd115d21b63d"


def _build(paths, fake_secrets, prefs=None, key=NET_KEY, rules_path=None):
    base = load_base_config(paths)
    rules = rules_path or (paths.rules_dir / f"{key}.json")
    return build_runtime_config(
        base,
        fake_secrets,
        key,
        rules,
        prefs or Prefs(),
        fake_secrets["clash_secret"],
    )


def test_build_runtime_config_substitutes_everything(paths, fake_secrets):
    prefs = Prefs(mixed_port=2081, clash_port=19090, fail_closed=True, log_level="debug")
    cfg = _build(paths, fake_secrets, prefs)
    dumped = json.dumps(cfg)
    assert not re.search(r"\{\{[A-Za-z0-9_]+\}\}", dumped)

    assert cfg["log"]["level"] == "debug"
    assert cfg["log"]["timestamp"] is True

    tun, mixed = cfg["inbounds"]
    assert tun["type"] == "tun"
    assert tun["tag"] == "tun-in"
    assert tun["interface_name"] == "ProxyGW"
    assert tun["address"] == ["172.19.0.1/30"]
    assert tun["mtu"] == 1420
    assert tun["auto_route"] is True
    assert tun["strict_route"] is True
    assert tun["stack"] == "system"
    assert "sniff" not in tun  # legacy fields removed in 1.13+; replaced by route action

    assert mixed == {
        "type": "mixed",
        "tag": "agent-proxy",
        "listen": "127.0.0.1",
        "listen_port": 2081,
    }
    assert isinstance(mixed["listen_port"], int)

    vm, direct = cfg["outbounds"]
    assert vm["type"] == "vless"
    assert vm["tag"] == "vm"
    assert vm["server"] == FAKE_IP
    assert vm["server_port"] == 443 and isinstance(vm["server_port"], int)
    assert vm["uuid"] == FAKE_UUID
    assert vm["flow"] == "xtls-rprx-vision"
    assert vm["tls"]["enabled"] is True
    assert vm["tls"]["server_name"] == FAKE_SNI
    assert vm["tls"]["utls"] == {"enabled": True, "fingerprint": "chrome"}
    assert vm["tls"]["reality"] == {
        "enabled": True,
        "public_key": FAKE_PUBLIC_KEY,
        "short_id": FAKE_SHORT_ID,
    }
    assert direct == {"type": "direct", "tag": "direct"}

    clash = cfg["experimental"]["clash_api"]
    assert clash["external_controller"] == "127.0.0.1:19090"
    assert clash["secret"] == FAKE_CLASH_SECRET


def test_build_runtime_config_rule_order_and_rule_set(paths, fake_secrets):
    rules_path = paths.rules_dir / f"{NET_KEY}.json"
    cfg = _build(paths, fake_secrets, rules_path=rules_path)
    route = cfg["route"]

    assert route["final"] == "direct"
    assert route["auto_detect_interface"] is True

    rules = route["rules"]
    # Sniff action must run before any routing decision (1.14 replacement for inbound sniff).
    assert rules[0] == {"action": "sniff"}

    def find(predicate):
        matches = [i for i, rule in enumerate(rules) if predicate(rule)]
        assert len(matches) == 1, f"expected exactly one matching rule, got {matches}"
        return matches[0]

    i_process = find(lambda r: r.get("process_name") == ["proxy-agent.exe", "python.exe"])
    i_agent = find(lambda r: r.get("inbound") == ["agent-proxy"])
    i_blocked = find(lambda r: r.get("rule_set") == ["blocked"])
    i_private = find(lambda r: r.get("ip_is_private") is True)
    i_dns = find(lambda r: r.get("protocol") == "dns")

    assert rules[i_process]["outbound"] == "direct"
    assert rules[i_agent]["outbound"] == "vm"
    assert rules[i_blocked]["outbound"] == "vm"
    assert rules[i_private]["outbound"] == "direct"
    assert rules[i_dns]["outbound"] == "direct"

    # Exact DECISIONS §4 order: sniff, agent-proxy -> process -> blocked -> private -> dns.
    # The agent inbound must come before the process rule: the agent process's own
    # proxy connection (python.exe / proxy-agent.exe) enters via agent-proxy and must
    # go to the VM, not be matched as "agent traffic goes direct".
    assert len(rules) == 6
    assert (i_agent, i_process, i_blocked, i_private, i_dns) == (1, 2, 3, 4, 5)
    assert i_agent < i_process < i_blocked < i_private < i_dns

    rule_set = route["rule_set"]
    assert len(rule_set) == 1
    assert rule_set[0]["type"] == "local"
    assert rule_set[0]["tag"] == "blocked"
    assert rule_set[0]["format"] == "source"
    assert rule_set[0]["path"] == str(rules_path)
    # Round-trip through JSON (what gets written to disk) preserves Windows paths.
    reparsed = json.loads(json.dumps(cfg))
    assert reparsed["route"]["rule_set"][0]["path"] == str(rules_path)


def test_build_runtime_config_missing_secret_and_bad_inputs(paths, fake_secrets):
    base = load_base_config(paths)
    incomplete = dict(fake_secrets)
    del incomplete["uuid"]
    with pytest.raises(KeyError):
        build_runtime_config(base, incomplete, NET_KEY, paths.rules_dir / "x.json", Prefs(), "s")

    with pytest.raises(ValueError):
        build_runtime_config(
            base, fake_secrets, "../escape", paths.rules_dir / "x.json", Prefs(), "s"
        )

    bad_base = json.loads(json.dumps(base))
    bad_base["route"]["final"] = "{{UNKNOWN_TOKEN}}"
    with pytest.raises(ValueError):
        build_runtime_config(bad_base, fake_secrets, NET_KEY, paths.rules_dir / "x.json", Prefs(), "s")

    with pytest.raises(ValueError):
        build_runtime_config(base, fake_secrets, NET_KEY, paths.rules_dir / "x.json", Prefs(), "")


def test_build_runtime_config_no_secret_leaks_in_logs(paths, fake_secrets, caplog):
    with caplog.at_level(logging.DEBUG):
        cfg = _build(paths, fake_secrets)
        write_runtime_config(paths, cfg)
        writer = make_config_writer(paths, None, fake_secrets, Prefs())
        written = writer("othernet0001")
        assert written == paths.singbox_runtime_json
    for secret_value in (FAKE_UUID, FAKE_PUBLIC_KEY, FAKE_SHORT_ID, FAKE_CLASH_SECRET):
        assert secret_value not in caplog.text


def test_make_config_writer_switches_rule_set_path(paths, fake_secrets):
    writer = make_config_writer(paths, None, fake_secrets, Prefs())
    p1 = writer(NET_KEY)
    cfg1 = json.loads(p1.read_text(encoding="utf-8"))
    assert cfg1["route"]["rule_set"][0]["path"] == str(paths.rules_dir / f"{NET_KEY}.json")
    assert cfg1["log"]["level"] == "info"

    p2 = writer("secondnet001")
    cfg2 = json.loads(p2.read_text(encoding="utf-8"))
    assert cfg2["route"]["rule_set"][0]["path"] == str(paths.rules_dir / "secondnet001.json")
    assert p1 == p2 == paths.singbox_runtime_json
    assert not list(paths.root.glob("*.tmp"))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_import_and_show_print_only_non_secret_info(paths, creds_file, capsys):
    protector = FakeProtector()
    rc = config_main(
        ["import", str(creds_file), "--root", str(paths.root)],
        protector=protector,
        paths=paths,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert FAKE_IP in out and "443" in out and FAKE_SNI in out
    for secret_value in (FAKE_UUID, FAKE_PUBLIC_KEY, FAKE_SHORT_ID):
        assert secret_value not in out
    stored = load_secrets(paths, protector)
    assert stored["clash_secret"] not in out

    rc = config_main(["show", "--root", str(paths.root)], protector=protector, paths=paths)
    assert rc == 0
    out2 = capsys.readouterr().out
    assert f"ip={FAKE_IP}" in out2
    for secret_value in (FAKE_UUID, FAKE_PUBLIC_KEY, FAKE_SHORT_ID, stored["clash_secret"]):
        assert secret_value not in out2


def test_cli_missing_file_returns_error(tmp_root, paths, capsys):
    rc = config_main(
        ["import", str(tmp_root / "nope.txt"), "--root", str(paths.root)],
        protector=FakeProtector(),
        paths=paths,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "error:" in err


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------


def test_setup_logging_rotating_no_duplicate_handlers(tmp_root, monkeypatch):
    log_dir = tmp_root / "logdir"
    monkeypatch.setenv("PROXYGATEWAY_LOG_DIR", str(log_dir))
    root_logger = logging.getLogger()
    before = list(root_logger.handlers)
    try:
        setup_logging(AppPaths(tmp_root), "agent", level="debug")
        setup_logging(AppPaths(tmp_root), "agent", level="debug")
        added = [h for h in root_logger.handlers if h not in before]
        from logging.handlers import RotatingFileHandler

        rotating = [h for h in added if isinstance(h, RotatingFileHandler)]
        assert len(rotating) == 1
        handler = rotating[0]
        assert handler.maxBytes == 2 * 1024 * 1024
        assert handler.backupCount == 5
        logging.getLogger("test.component").debug("hello-log-line")
        handler.flush()
        content = (log_dir / "agent.log").read_text(encoding="utf-8")
        assert "hello-log-line" in content
    finally:
        for handler in list(root_logger.handlers):
            if handler not in before:
                root_logger.removeHandler(handler)
                try:
                    handler.close()
                except Exception:
                    pass
