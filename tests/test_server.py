"""Offline tests for changing the target server from the tray (core.server)."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from core.config import (
    AppPaths,
    load_secrets,
    merge_server_settings,
    save_secrets,
    validate_server_settings,
)
from core.server import ServerSettingsManager

OLD_UUID = "00000000-0000-4000-8000-000000000001"
NEW_UUID = "00000000-0000-4000-8000-000000000002"
OLD_PUBLIC_KEY = "A" * 43
NEW_PUBLIC_KEY = "B" * 43
OLD_SHORT_ID = "a1b2c3d4"
OLD_CLASH = "c1a5c0ffee0123456789abcdef012345"
OLD_IP = "203.0.113.7"
NEW_IP = "198.51.100.42"


class FakeProtector:
    """Reversible in-memory stand-in for DPAPI."""

    def protect(self, data: bytes) -> bytes:
        return b"X" + data[::-1]

    def unprotect(self, blob: bytes) -> bytes:
        assert blob[:1] == b"X"
        return blob[1:][::-1]


def base_secrets() -> dict:
    return {
        "ip": OLD_IP,
        "port": 443,
        "uuid": OLD_UUID,
        "public_key": OLD_PUBLIC_KEY,
        "short_id": OLD_SHORT_ID,
        "sni": "www.microsoft.com",
        "flow": "xtls-rprx-vision",
        "utls_fingerprint": "chrome",
        "security": "reality",
        "protocol": "vless",
        "transport": "tcp",
        "singbox_version": "1.14.9",
        "clash_secret": OLD_CLASH,
    }


def valid_dialog_values(**overrides) -> dict:
    values = {
        "ip": NEW_IP,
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


@pytest.fixture
def tmp_root():
    base = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-server-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def paths(tmp_root):
    return AppPaths(tmp_root).ensure()


@pytest.fixture
def protector():
    return FakeProtector()


@pytest.fixture
def stored(paths, protector):
    save_secrets(paths, base_secrets(), protector)
    return base_secrets()


# ---------------------------------------------------------------------------
# Validation / merge
# ---------------------------------------------------------------------------


def test_validate_server_settings_normalises_and_fills_defaults() -> None:
    result = validate_server_settings(
        {
            "ip": " 198.51.100.42 ",
            "port": " 8443 ",
            "uuid": NEW_UUID,
            "public_key": NEW_PUBLIC_KEY,
            "short_id": "",
            "sni": "www.cloudflare.com",
            "flow": "",
            "utls_fingerprint": "",
        }
    )
    assert result == {
        "ip": "198.51.100.42",
        "port": 8443,
        "uuid": NEW_UUID,
        "public_key": NEW_PUBLIC_KEY,
        "short_id": "",
        "sni": "www.cloudflare.com",
        "flow": "xtls-rprx-vision",
        "utls_fingerprint": "chrome",
        "security": "reality",
        "protocol": "vless",
        "transport": "tcp",
    }


def test_validate_server_settings_accepts_ipv6_literal() -> None:
    result = validate_server_settings(
        {
            "ip": "2001:db8::1",
            "port": "443",
            "uuid": NEW_UUID,
            "public_key": NEW_PUBLIC_KEY,
            "short_id": "1a2b3c4d",
            "sni": "www.microsoft.com",
        }
    )
    assert result["ip"] == "2001:db8::1"
    assert result["short_id"] == "1a2b3c4d"
    assert result["port"] == 443


@pytest.mark.parametrize(
    "field, value, needle",
    [
        ("ip", "", "Server address is required"),
        ("ip", "https://203.0.113.7", "not a URL"),
        ("ip", "203.0.113.7/path", "not a URL"),
        ("ip", "2001:db8::1:zz", "not a URL"),
        ("port", "", "Port must be a number"),
        ("port", "0", "Port must be between"),
        ("port", "65536", "Port must be between"),
        ("port", "abc", "Port must be a number"),
        ("uuid", "not-a-uuid", "UUID must look like"),
        ("public_key", "short", "Public key looks too short"),
        ("short_id", "xyz", "Short ID must be"),
        ("short_id", "1" * 17, "Short ID must be"),
        ("sni", "localhost", "SNI must be a hostname"),
    ],
)
def test_validate_server_settings_rejects_bad_values(field, value, needle) -> None:
    values = valid_dialog_values(uuid=NEW_UUID, public_key=NEW_PUBLIC_KEY)
    values[field] = value
    with pytest.raises(ValueError, match=needle):
        validate_server_settings(values)


def test_merge_server_settings_keeps_non_server_keys() -> None:
    existing = base_secrets()
    merged = merge_server_settings(
        existing,
        valid_dialog_values(uuid=NEW_UUID, public_key=NEW_PUBLIC_KEY, short_id="ab12"),
    )
    assert merged["ip"] == NEW_IP
    assert merged["port"] == 8443
    assert merged["uuid"] == NEW_UUID
    assert merged["public_key"] == NEW_PUBLIC_KEY
    assert merged["short_id"] == "ab12"
    assert merged["clash_secret"] == OLD_CLASH
    assert merged["singbox_version"] == "1.14.9"
    assert existing["ip"] == OLD_IP  # input not mutated


# ---------------------------------------------------------------------------
# Manager: read / apply / DPAPI
# ---------------------------------------------------------------------------


def test_manager_current_never_returns_secret_values(paths, protector, stored) -> None:
    manager = ServerSettingsManager(paths, protector)
    current = manager.current()
    assert current["ip"] == OLD_IP
    assert current["port"] == "443"
    assert current["sni"] == "www.microsoft.com"
    assert current["uuid"] == ""
    assert current["public_key"] == ""
    assert current["short_id"] == ""
    assert OLD_UUID not in repr(current)
    assert OLD_PUBLIC_KEY not in repr(current)
    assert "has_uuid" not in current


def test_manager_current_and_load_empty_without_secrets(paths, protector) -> None:
    manager = ServerSettingsManager(paths, protector)
    assert manager.load() == {}
    assert manager.current() == {}
    assert manager.describe() == "no server configured"


def test_manager_describe_shows_host_port_only(paths, protector, stored) -> None:
    manager = ServerSettingsManager(paths, protector)
    assert manager.describe() == f"{OLD_IP}:443"


def test_manager_apply_keeps_blank_secrets_and_persists_dpapi(paths, protector, stored) -> None:
    applied: list[dict] = []
    manager = ServerSettingsManager(paths, protector, on_apply=applied.append)

    summary = manager.apply(valid_dialog_values())

    assert summary["ip"] == NEW_IP
    assert summary["port"] == 8443
    assert summary["sni"] == "www.cloudflare.com"
    assert NEW_UUID not in repr(summary)
    assert OLD_PUBLIC_KEY not in repr(summary)

    on_disk = load_secrets(paths, protector)
    assert on_disk["ip"] == NEW_IP
    assert on_disk["port"] == 8443
    assert on_disk["sni"] == "www.cloudflare.com"
    # Blank dialog fields kept the stored credentials.
    assert on_disk["uuid"] == OLD_UUID
    assert on_disk["public_key"] == OLD_PUBLIC_KEY
    assert on_disk["short_id"] == OLD_SHORT_ID
    assert on_disk["clash_secret"] == OLD_CLASH

    assert len(applied) == 1
    assert applied[0]["uuid"] == OLD_UUID
    assert applied[0]["clash_secret"] == OLD_CLASH

    raw = paths.secrets_json.read_text(encoding="utf-8")
    assert NEW_IP not in raw
    assert OLD_UUID not in raw
    assert OLD_PUBLIC_KEY not in raw
    assert OLD_CLASH not in raw


def test_manager_apply_replaces_secrets_when_typed(paths, protector, stored) -> None:
    manager = ServerSettingsManager(paths, protector)
    manager.apply(
        valid_dialog_values(
            uuid=NEW_UUID,
            public_key=NEW_PUBLIC_KEY,
            short_id="ab12cd34",
        )
    )
    on_disk = load_secrets(paths, protector)
    assert on_disk["uuid"] == NEW_UUID
    assert on_disk["public_key"] == NEW_PUBLIC_KEY
    assert on_disk["short_id"] == "ab12cd34"
    assert on_disk["clash_secret"] == OLD_CLASH


def test_manager_apply_rejects_invalid_without_touching_store(paths, protector, stored) -> None:
    applied: list[dict] = []
    manager = ServerSettingsManager(paths, protector, on_apply=applied.append)
    before = paths.secrets_json.read_bytes()

    with pytest.raises(ValueError, match="Port must be between"):
        manager.apply(valid_dialog_values(port="99999"))

    assert applied == []
    assert paths.secrets_json.read_bytes() == before
    assert load_secrets(paths, protector)["ip"] == OLD_IP


def test_manager_apply_without_stored_secrets_requires_credentials(paths, protector) -> None:
    manager = ServerSettingsManager(paths, protector)
    with pytest.raises(ValueError, match="UUID is required"):
        manager.apply(valid_dialog_values())


def test_manager_apply_surfaces_callback_failure_after_saving(paths, protector, stored) -> None:
    def boom(_secrets):
        raise OSError("restart failed")

    manager = ServerSettingsManager(paths, protector, on_apply=boom)
    with pytest.raises(OSError, match="restart failed"):
        manager.apply(valid_dialog_values())
    # New target was persisted so the next start uses it.
    assert load_secrets(paths, protector)["ip"] == NEW_IP
