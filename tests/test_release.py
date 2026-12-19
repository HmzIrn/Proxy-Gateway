"""Tests for deploy/release.py server bundle packaging (offline)."""

from __future__ import annotations

import shutil
import tempfile
import zipfile
from pathlib import Path

import pytest

from deploy.release import (
    BUNDLE_FILES,
    build_server_bundle,
    project_version,
    sha256_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def tmp_root():
    base = Path(tempfile.gettempdir()) / "opencode"
    base.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pg-release-", dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_build_server_bundle_contains_only_generic_files(tmp_root) -> None:
    # Put a fake credentials file next to the real ones; it must not be zipped.
    vm_dir = tmp_root / "vm"
    shutil.copytree(REPO_ROOT / "deploy" / "vm", vm_dir)
    (vm_dir / "credentials.txt").write_text(
        "ip=192.0.2.200\nuuid=TOP_SECRET_MARKER\n", encoding="utf-8"
    )
    (vm_dir / "server-state.env").write_text("PRIVATE_KEY=TOP_SECRET_MARKER\n", encoding="utf-8")

    archive = build_server_bundle(tmp_root / "out", version="9.9.9", vm_dir=vm_dir)

    assert archive.name == "proxy-gateway-server-9.9.9.zip"
    with zipfile.ZipFile(archive) as zf:
        names = sorted(zf.namelist())
        assert names == [
            "proxy-gateway-server/README.md",
            "proxy-gateway-server/VERSION.txt",
            "proxy-gateway-server/hardening.md",
            "proxy-gateway-server/server.json.tpl",
            "proxy-gateway-server/setup.sh",
        ]
        assert zf.read("proxy-gateway-server/VERSION.txt") == b"9.9.9\n"
        joined = b"".join(zf.read(name) for name in names)
        assert b"TOP_SECRET_MARKER" not in joined
        assert b"192.0.2.200" not in joined
        # Generic README/DEPLOY must not contain the owner's VM IP or OCID.
        assert b"203.0.113.10" not in joined
        assert b"ocid1.securitylist" not in joined
        # setup.sh keeps its executable bit in the zip metadata.
        setup_info = zf.getinfo("proxy-gateway-server/setup.sh")
        assert (setup_info.external_attr >> 16) & 0o111 == 0o111


def test_build_server_bundle_uses_pyproject_version(tmp_root) -> None:
    assert project_version() == "0.1.0"
    archive = build_server_bundle(tmp_root / "out")
    assert archive.name == "proxy-gateway-server-0.1.0.zip"
    assert len(sha256_file(archive)) == 64


def test_build_server_bundle_missing_source_raises(tmp_root) -> None:
    with pytest.raises(FileNotFoundError):
        build_server_bundle(tmp_root / "out", version="1", vm_dir=tmp_root / "missing")


def test_windows_build_requests_admin_elevation() -> None:
    spec = (REPO_ROOT / "deploy" / "windows" / "proxy-agent.spec").read_text(encoding="utf-8")
    assert "uac_admin=True" in spec, "PyInstaller rewrites requestedExecutionLevel from uac_admin"
    manifest = (REPO_ROOT / "deploy" / "windows" / "proxy-agent.manifest").read_text(
        encoding="utf-8"
    )
    assert 'level="requireAdministrator"' in manifest


def test_deploy_vm_has_all_bundle_sources() -> None:
    for source_name, _ in BUNDLE_FILES:
        path = REPO_ROOT / "deploy" / "vm" / source_name
        assert path.is_file(), path
    # credentials must never be tracked by git (checked in gitignore patterns).
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8", errors="replace")
    assert "**/credentials*" in gitignore
