"""Package the server-side deployment bundle for GitHub releases.

Creates ``dist/proxy-gateway-server-<version>.zip`` containing only the generic
VM deployment files (never ``credentials.txt`` or any key material)::

    proxy-gateway-server/
        README.md          (from deploy/vm/DEPLOY.md)
        setup.sh
        server.json.tpl
        hardening.md

Usage::

    python deploy/release.py                    # version from pyproject.toml
    python deploy/release.py --version 0.1.0 --out-dir dist
"""

from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
VM_DIR = REPO_ROOT / "deploy" / "vm"

#: (source path relative to deploy/vm, archive name inside the folder)
BUNDLE_FILES: tuple[tuple[str, str], ...] = (
    ("DEPLOY.md", "README.md"),
    ("setup.sh", "setup.sh"),
    ("server.json.tpl", "server.json.tpl"),
    ("hardening.md", "hardening.md"),
)

FORBIDDEN_NAME_PARTS = ("credential", "secret", "private", ".key", ".pem")


def project_version(repo_root: Path = REPO_ROOT) -> str:
    """Read ``[project].version`` from pyproject.toml (fallback ``0.1.0``)."""

    path = Path(repo_root) / "pyproject.toml"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return "0.1.0"
    match = re.search(r'(?m)^\s*version\s*=\s*["\']([^"\']+)["\']', text)
    return match.group(1) if match else "0.1.0"


def _safe_member(name: str) -> bool:
    lowered = name.lower()
    if any(part in lowered for part in FORBIDDEN_NAME_PARTS):
        return False
    return not name.endswith(".env")


def build_server_bundle(
    out_dir: Path | str,
    *,
    version: str | None = None,
    vm_dir: Path | str = VM_DIR,
) -> Path:
    """Write the server ZIP and return its path."""

    vm = Path(vm_dir)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    version = version or project_version()
    archive = out / f"proxy-gateway-server-{version}.zip"
    folder = "proxy-gateway-server"

    for source_name, _ in BUNDLE_FILES:
        source = vm / source_name
        if not source.is_file():
            raise FileNotFoundError(f"missing server deployment file: {source}")

    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for source_name, archive_name in BUNDLE_FILES:
            member = f"{folder}/{archive_name}"
            if not _safe_member(archive_name):
                raise ValueError(f"refusing to package forbidden file: {archive_name}")
            info = zipfile.ZipInfo.from_file(vm / source_name, member)
            # Keep the unix exec bit on setup.sh so unzip preserves it where supported.
            mode = 0o755 if archive_name.endswith(".sh") else 0o644
            info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, (vm / source_name).read_bytes())
        # Marker file so users of the unzipped folder see the version at a glance.
        zf.writestr(f"{folder}/VERSION.txt", f"{version}\n")

    return archive


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package the server deployment ZIP")
    parser.add_argument("--version", default=None, help="Release version (default: pyproject.toml)")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory")
    parser.add_argument("--vm-dir", default=str(VM_DIR), help="Source deploy/vm directory")
    args = parser.parse_args(argv)

    archive = build_server_bundle(args.out_dir, version=args.version, vm_dir=args.vm_dir)
    print(archive)
    print(f"sha256  {sha256_file(archive)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
