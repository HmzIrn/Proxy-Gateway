# Proxy Gateway

Per-network selective proxy gateway for Windows. Sites blocked by the local router
(SNI-filtered) are learned automatically and routed through a free Oracle Cloud VM;
everything else stays on the native network path.

- **Design & reasoning:** [`DECISIONS.md`](DECISIONS.md)
- **Build checklist:** [`CHECKLIST.md`](CHECKLIST.md)
- **Learning guide, architecture and current status:** [`docs/IMPLEMENTATION_GUIDE.md`](docs/IMPLEMENTATION_GUIDE.md)
- **Live QA matrix scripts + manual checklist:** [`tests/integration/README.md`](tests/integration/README.md)

## Architecture in one paragraph

`sing-box` (TUN mode) captures all traffic and routes it by rule: known-blocked domains go
out a VLESS + Reality tunnel to the Oracle VM, everything else goes `direct`. A Python
background app observes sing-box's connection table, probes suspected failures direct vs.
through the proxy, records confirmed blocked hosts in a **per-network** profile, regenerates
the rule set, and hot-reloads sing-box. A tray icon exposes state and manual controls.

## Requirements

- **Requirements:** Windows 10/11, Python 3.12
- **Admin rights:** TUN adapter needs administrator; the built exe carries a
  `requireAdministrator` manifest (manual launch prompts UAC, logon task runs elevated)
- **Server:** your own VM running the bundled server-side deployment (VLESS + Reality);
  change it anytime from the tray menu (**Change server…**) without editing files
- **Releases:** the tray app (`proxy-agent.exe`) and the server deployment bundle
  (`proxy-gateway-server-<version>.zip`) are attached to GitHub releases

## Repository layout

```
core/       agent logic: contracts (frozen), netid, store, prober, ruleset, observer, supervisor, engine
client/     sing-box config template + bundled binary/wintun (gitignored)
ui/         tray + dialogs + autostart
deploy/     deploy/vm (Oracle VM) and deploy/windows (install_task.ps1)
tools/      diagnose.py — network blocking classifier
tests/      unit + integration tests, fakes
```

## Setup

```powershell
git init
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest
```

Full build steps and ownership rules live in `CHECKLIST.md` and `DECISIONS.md` §8.

## Run & build

```powershell
# seed DPAPI-protected VM credentials once
python -m core.config import deploy/vm/credentials.txt
# run from source (elevated shell so sing-box can create the TUN adapter)
python main.py
# build dist\proxy-agent.exe (onefile, noconsole, UAC admin manifest, bundles sing-box + wintun)
python deploy\windows\build.py
# package the server-side deployment bundle for releases
python deploy\release.py
# elevated smoke run of the exe (tray appears, exits cleanly after N seconds)
dist\proxy-agent.exe --smoke-seconds 10
# live elevated check of TUN capture, agent proxy, force/never-proxy routing
python tools\live_check.py
# register logon autostart (elevated, once)
powershell -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -ExePath "$PWD\dist\proxy-agent.exe"
```

## Troubleshooting

- `pytest` errors with `Access is denied` on `…\pytest-of-<user>`: the default temp
  directory is locked on this machine. Run pytest with a writable base, e.g.
  `$env:PYTEST_DEBUG_TEMPROOT = "$env:TEMP\opencode\pytest-tmp"; pytest`.
