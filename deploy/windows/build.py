"""Build the onefile tray app (dist/proxy-agent.exe).

Steps:
1. Verify bundled sing-box + wintun are present under ``client/singbox``.
2. Generate ``build/proxy-agent.ico`` from ``ui.tray.make_icon("active")``.
3. Run PyInstaller on ``deploy/windows/proxy-agent.spec``.

Usage (repo root): python deploy/windows/build.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ICON = ROOT / "build" / "proxy-agent.ico"


def ensure_icon() -> Path:
    ICON.parent.mkdir(parents=True, exist_ok=True)
    if not ICON.exists():
        sys.path.insert(0, str(ROOT))
        from ui.tray import make_icon

        image = make_icon("active")
        image.save(ICON, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
        print(f"generated {ICON}")
    return ICON


def main() -> int:
    for name in ("sing-box.exe", "wintun.dll"):
        path = ROOT / "client" / "singbox" / name
        if not path.exists():
            print(f"missing bundled binary: {path}", file=sys.stderr)
            return 2
    if not (ROOT / "client" / "config.base.json").exists():
        print("missing client/config.base.json", file=sys.stderr)
        return 2
    ensure_icon()
    pyinstaller = shutil.which("pyinstaller")
    cmd = (
        [pyinstaller, "--clean", "--noconfirm", str(ROOT / "deploy" / "windows" / "proxy-agent.spec")]
        if pyinstaller
        else [sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm", str(ROOT / "deploy" / "windows" / "proxy-agent.spec")]
    )
    print("running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
