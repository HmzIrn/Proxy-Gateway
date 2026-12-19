# Proxy Gateway

Per-network selective proxy gateway for Windows. Only hosts that fail on the local
network (typically SNI-filtered sites) are routed through your own Linux VM over a
VLESS + Reality tunnel; everything else stays on the native network path. Confirmed
blocked hosts are learned automatically and recorded **per network**, so switching
between networks never mixes profiles.

- **Design & decisions:** [`DECISIONS.md`](DECISIONS.md)
- **Implementation guide:** [`docs/IMPLEMENTATION_GUIDE.md`](docs/IMPLEMENTATION_GUIDE.md)
- **Server deployment guide (generic bundle copy):** [`deploy/vm/DEPLOY.md`](deploy/vm/DEPLOY.md)
- **Client data-plane notes:** [`client/README.md`](client/README.md)
- **Build checklist / history:** [`CHECKLIST.md`](CHECKLIST.md)
- **Live QA harness:** [`tests/integration/README.md`](tests/integration/README.md)

---

## Contents

1. [How it works](#how-it-works)
2. [Requirements](#requirements)
3. [Quick start](#quick-start)
4. [Deploy the server](#deploy-the-server)
5. [Set up the Windows client](#set-up-the-windows-client)
6. [Run and use the tray app](#run-and-use-the-tray-app)
7. [Autostart at logon](#autostart-at-logon)
8. [Change, rotate, or replace the server](#change-rotate-or-replace-the-server)
9. [Build from source](#build-from-source)
10. [Testing and diagnostics](#testing-and-diagnostics)
11. [Runtime files, logs, and data](#runtime-files-logs-and-data)
12. [Troubleshooting](#troubleshooting)
13. [Security checklist](#security-checklist)
14. [Updating and uninstalling](#updating-and-uninstalling)

---

## How it works

```
Windows apps (browsers, games, etc.)
              │
              ▼
   sing-box TUN adapter "ProxyGW"
              │
     route rules by domain:
     ├─ agent/proxy probes, private IPs, DNS, everything else → direct
     └─ learned blocked domains (rules/<network-key>.json)       → VLESS + Reality → your VM
                                                                                     │
                                                                                     ▼
                                                                              Linux VM (sing-box)
                                                                              TCP 443, VLESS+Reality
```

- **Data plane:** a bundled `sing-box` instance runs as a TUN adapter (`ProxyGW`) and
  routes by rule. `route.final` is `direct`; the VM is used only for hosts in the
  current network's learned rule set.
- **Agent:** a Python tray application detects the current network, reads
  sing-box's connection table through its local Clash API, probes unexplained
  failures direct and through the local proxy inbound (`127.0.0.1:1081`), and records
  confirmed blocked hosts.
- **Learning loop:** a failed direct request becomes a candidate. The prober checks
  direct access (8 s, TLS handshake plus at least one byte read) against the proxy
  path (4 s). When the direct probe fails and the proxy works, the host is stored
  with full confidence and added to the rule set. The rule set is rewritten and
  sing-box is restarted to apply it (sing-box 1.14.9's Clash config reload API is a
  no-op, so restart is the supported reload path). The first request to a new blocked
  host may fail or wait for the probe; subsequent requests go through the VM.
- **Per-network profiles:** profiles are keyed by a hash of connection type, SSID
  (for Wi-Fi), gateway MAC, and subnet. A profile and its rule set live in separate
  files per network, so one network cannot corrupt another.
- **Tray app:** shows state/current network/blocked count, and provides pause/resume,
  force/never proxy, change server, open records, reload rules, restart tunnel, copy
  diagnostics, and exit.

---

## Requirements

### Windows client

- Windows 10 or 11 (64-bit).
- **Administrator privileges.** Creating the TUN adapter requires elevation. The
  built `proxy-agent.exe` carries a `requireAdministrator` UAC manifest; launching
  it manually prompts for UAC. The optional logon task runs it elevated without a
  prompt.
- **From-source runs only:** Python 3.12, `pip`, and Git. Building the exe also
  needs PyInstaller (`pip install "pyinstaller>=6"`).
- **One-time credential import:** Python 3.12 and a checkout of this repository (the
  `core.config` CLI encrypts credentials with Windows DPAPI for the current Windows
  user and machine). This is true even when using the prebuilt release exe.

### Server VM

- Ubuntu 22.04 or 24.04 (x86_64/amd64 or arm64/aarch64), root/sudo access, and outbound
  internet access to download sing-box from GitHub.
- A public IPv4 address (or reachable DNS name) and one open inbound TCP port
  (default **443**).
- Cloud provider firewall/security-list access to open that port. `setup.sh` also
  opens the port in the VM's own iptables and persists it.
- Optional: OCI CLI on the VM only if you use `--vcn --seclist-ocid` to update an
  Oracle Cloud security list automatically.

### Releases

GitHub releases provide:

- `proxy-agent.exe` — single-file Windows tray app with bundled sing-box, wintun,
  and client config template.
- `proxy-gateway-server-<version>.zip` — generic server deployment package
  (`README.md`, `setup.sh`, `server.json.tpl`, `hardening.md`). It contains no
  credentials, keys, or owner-specific values.

---

## Quick start

1. **Deploy the server** (or use an existing compatible VM):
   - Open TCP 443 in the cloud firewall.
   - Copy the server bundle files to the VM and run `sudo bash setup.sh --public-ip YOUR_VM_IP --hardening`.
   - Save the printed credentials block in a local file outside the repository.
2. **Import credentials on Windows once** from a repository checkout:
   ```powershell
   py -3.12 -m core.config import "$env:USERPROFILE\Downloads\proxy-credentials.txt"
   ```
3. **Start the agent:** double-click `proxy-agent.exe` (accept the UAC prompt) or,
   from an elevated terminal, run `python main.py`.
4. **Verify:** the tray icon appears; visit an unblocked site (stays direct) and a
   normally blocked site (is learned and routed via the VM).
5. **Optional:** install the logon task from an elevated PowerShell so future logons
   start elevated without a prompt.

Detailed steps follow.

---

## Deploy the server

The server is a small Linux VM running sing-box with a VLESS + Reality inbound on
TCP 443. The provisioning script is idempotent: re-running it keeps keys and UUID
unless `--rotate` is passed, and only restarts sing-box when config/version changes.

### 1. Get the server files

Download `proxy-gateway-server-<version>.zip` from the GitHub release and extract it
on your workstation, or copy the files from the checkout's `deploy/vm/` directory.

The bundle contains:

| File | Purpose |
|---|---|
| `README.md` | Server deployment guide (the contents of `deploy/vm/DEPLOY.md`). |
| `setup.sh` | Idempotent provisioning script, run as root on the VM. |
| `server.json.tpl` | sing-box server config template rendered by `setup.sh`. |
| `hardening.md` | Optional SSH/fail2ban/firewall hardening notes and checks. |

### 2. Open the inbound port

In your cloud provider's console (or CLI), allow **TCP 443** (or your chosen port)
from `0.0.0.0/0`. Examples: VCN security list on Oracle Cloud, security group on AWS,
firewall rule on other providers.

On Oracle Cloud, the setup script can append the rule for you when run on a host
with OCI CLI configured:

```bash
sudo bash /tmp/vm-setup/setup.sh --vcn --seclist-ocid <SECLIST_OCID> --public-ip YOUR_VM_IP
```

Manual console/CLI changes are equally fine; the important part is that the port is
open in the provider firewall **and** on the VM (the script handles the VM iptables).

### 3. Copy files to the VM and provision

From your workstation (PowerShell or bash):

```bash
ssh ubuntu@YOUR_VM_IP "mkdir -p /tmp/vm-setup && chmod 700 /tmp/vm-setup"
scp proxy-gateway-server/setup.sh proxy-gateway-server/server.json.tpl proxy-gateway-server/hardening.md \
  ubuntu@YOUR_VM_IP:/tmp/vm-setup/
ssh ubuntu@YOUR_VM_IP
```

On the VM:

```bash
sudo bash /tmp/vm-setup/setup.sh --public-ip YOUR_VM_IP --hardening
```

`--public-ip` is optional (the script auto-detects the public address when omitted);
passing it explicitly makes the printed credentials unambiguous. `--hardening`
disables SSH password/root login and installs fail2ban; omit it only if you manage
hardening yourself.

The script performs:

1. **iptables** — inserts/keeps an `ACCEPT tcp/<port> NEW` rule above any
   `REJECT`/`DROP`, installs `iptables-persistent` if needed, and persists the rules.
2. **sysctl** — writes `/etc/sysctl.d/99-proxy.conf` (`fq` + `bbr`) and applies it.
3. **sing-box** — downloads and installs pinned sing-box (default `1.14.9`) to
   `/usr/local/bin/sing-box` if missing or a different version.
4. **state** — on first run generates a Reality keypair, UUID, and 8-hex `short_id`,
   storing them in `/etc/sing-box/state.env` (mode 0600). Re-runs reuse them.
5. **config** — renders `/etc/sing-box/config.json` (mode 0600) from
   `server.json.tpl`, then validates it with `sing-box check`.
6. **systemd** — writes and enables `sing-box.service` and restarts it when needed.
7. **hardening** — applies SSH/fail2ban hardening when `--hardening` is passed.
8. **credentials** — prints a `key=value` block to stdout. Save it securely now;
   it is not stored in the repository.

Useful options:

| Flag | Meaning |
|---|---|
| `--public-ip IP` | Address emitted in credentials; auto-detected when omitted. |
| `--port N` | Listening port (default `443`); also opened in iptables. |
| `--sni HOST` | Reality handshake SNI (default `www.microsoft.com`); use a reachable, unblocked TLS host. |
| `--version X.Y.Z` | sing-box release to install (default `1.14.9`). |
| `--hardening` | Apply SSH hardening and fail2ban. |
| `--vcn --seclist-ocid OCID` | Oracle Cloud only: append the port rule to a VCN security list. |
| `--rotate` | Generate new Reality keypair, UUID, and short_id; re-render config and restart. |
| `--creds-out PATH` | Also write the credentials block to a root-owned file (mode 0600). |
| `--print-creds` | Print current credentials without changing anything. |
| `--tpl PATH` | Use an alternate server config template. |

Example saved credentials block (placeholder values):

```ini
protocol=vless
transport=tcp
flow=xtls-rprx-vision
security=reality
utls_fingerprint=chrome
ip=YOUR_VM_IP
port=443
uuid=<generated uuid>
public_key=<generated Reality public key>
short_id=<generated short_id>
sni=www.microsoft.com
sing_box_version=1.14.9
```

Treat this block as a secret: anyone with these values can use your VM as a proxy.
The Reality **private key never leaves the VM** (`/etc/sing-box/state.env`, mode 0600).

### 4. Verify the server

On the VM:

```bash
sing-box version | head -1
sudo sing-box check -c /etc/sing-box/config.json && echo CHECK_OK
systemctl status sing-box --no-pager
sudo ss -tlnp | grep ':443 '
sudo iptables -S INPUT
sysctl -n net.ipv4.tcp_congestion_control net.core.default_qdisc
```

Expected: a version line for the installed sing-box, `CHECK_OK`, service `active
(running)`, a listener on port 443, an `ACCEPT tcp/443` rule before any `REJECT`, and
`bbr` + `fq`.

From the Windows workstation, a quick port check (replace the placeholder address):

```powershell
python -c "import socket,time; t=time.time(); s=socket.create_connection(('YOUR_VM_IP',443),timeout=6); print('open %.0f ms' % ((time.time()-t)*1000)); s.close()"
```

- **Timeout** → the port is blocked in the cloud firewall or the VM iptables rule is
  missing/misordered.
- **Connection refused / RST** → firewalls are open, but sing-box is not listening:
  check `systemctl status sing-box` and `sudo journalctl -u sing-box -n 50`.
- **Connected** → proceed to client setup.

Clean up the temporary VM directory (it may contain rendered credentials if you
used `--creds-out`):

```bash
sudo rm -rf /tmp/vm-setup
```

---

## Set up the Windows client

### 1. Get the client application

Choose one:

- **Prebuilt release (recommended for normal use):** download `proxy-agent.exe`
  from the GitHub release and place it in a permanent folder, e.g.
  `C:\Tools\ProxyGateway\proxy-agent.exe`.
- **From source:** follow [Build from source](#build-from-source), or run directly
  with `python main.py` after installing the Python requirements and bundled binaries.

### 2. Save the credentials block

Save the block printed by `setup.sh` to a local file **outside the repository**, for
example `%USERPROFILE%\Downloads\proxy-credentials.txt`. Do not commit it, paste it
into logs/issues, or store it in plaintext long-term — the app encrypts it with
Windows DPAPI on import.

### 3. Import credentials once (DPAPI encryption)

The app stores secrets in `%LOCALAPPDATA%\ProxyGateway\secrets.json`, encrypted with
Windows DPAPI for the current user on this machine. Run the import CLI once from a
repository checkout (Python 3.12):

```powershell
git clone https://github.com/HmzIrn/Proxy-Gateway.git
cd Proxy-Gateway
py -3.12 -m core.config import "$env:USERPROFILE\Downloads\proxy-credentials.txt"
```

The import prints only a non-secret summary (`ip`, `port`, `sni`, `flow`,
fingerprint, security, version) and writes the encrypted file. Verify it with:

```powershell
py -3.12 -m core.config show
```

Notes:

- DPAPI encryption is bound to the current Windows user and machine. Copying
  `secrets.json` to another machine/user will not work; re-import the credentials
  block there instead.
- `--root PATH` overrides the data directory for isolated/test runs; omit it for
  normal use.
- After importing new credentials while the tray app is already running, restart the
  app (or use the tray's **Change server…** dialog instead; see below).

### 4. If running from source: install dependencies and bundled binaries

These steps are only needed when running `python main.py` from a checkout. The
prebuilt `proxy-agent.exe` already contains these files.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Place the pinned Windows binaries under `client\singbox\` (gitignored):

| File | Version | Source | SHA-256 |
|---|---|---|---|
| `client\singbox\sing-box.exe` | 1.14.9 (windows-amd64) | <https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip> | `3b05bed4dcbfcaf2cea3de786486d8bcc0354582b104a31db67c3a7c27ff9b2c` |
| `client\singbox\wintun.dll` | 0.14.1 (amd64) | <https://www.wintun.net/builds/wintun-0.14.1.zip> | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |

Verify downloads before using them:

```powershell
Get-FileHash client\singbox\sing-box.exe -Algorithm SHA256
Get-FileHash client\singbox\wintun.dll -Algorithm SHA256
```

Then continue to **Run and use the tray app**.

---

## Run and use the tray app

### Start the app

- **Prebuilt exe:** double-click `proxy-agent.exe` and accept the UAC prompt, or from
  a terminal:
  ```powershell
  Start-Process .\proxy-agent.exe -Verb RunAs
  ```
  The app requires administrator elevation because it creates the `ProxyGW` TUN
  adapter.
- **From source:** open a PowerShell window **as Administrator**, activate the venv,
  and start it:
  ```powershell
  .venv\Scripts\Activate.ps1
  python main.py
  ```
  Use `python main.py --root PATH` for a separate data directory. `--smoke-seconds N`
  starts the tray and exits automatically after `N` seconds (useful for automated
  smoke checks).

A single-instance guard prevents two agents from running at once; a second launch
exits quietly. If `secrets.json` is missing, the app shows an error and exits with
code `2` after logging the path — run the one-time import above.

### Tray icon and status

The tray icon color reflects engine state:

| State | Color | Meaning |
|---|---|---|
| `active` | Green | Tunnel is running; blocked hosts route via the VM. |
| `learning` | Amber | A candidate failed direct and is being probed/learned. |
| `idle` | Grey | No tunnel work/rules active or waiting for traffic. |
| `starting` | Light grey | Engine/tunnel is starting. |
| `paused` | Blue | Paused by the user; traffic stays direct. |
| `vm-down` | Red | Tunnel server is unreachable from the client. |
| `error` | Dark red | Engine error; check logs/diagnostics. |

The disabled top menu entry shows `<state> - <network> - <count> blocked`.

### Tray menu

| Item | What it does |
|---|---|
| **Pause / Resume** | Stops/resumes routing through the tunnel; paused keeps the native path. |
| **Force-proxy domain…** | Adds the host to the current network as a manual blocked record (`confidence = 1.0`, 1-hour TTL, method `manual`) and reloads rules so it uses the VM. Also clears any "never proxy" entry for that host. |
| **Never proxy domain…** | Adds the host to the current network's whitelist, removes it from learned rules, and stops the observer from learning it; it stays direct. |
| **Change server…** | Edits target server settings and restarts the tunnel after saving (see below). |
| **Open records folder** | Opens `%LOCALAPPDATA%\ProxyGateway` in Explorer. |
| **Reload rules** | Rewrites the current network's rule file and reloads the tunnel. |
| **Restart tunnel** | Stops and restarts sing-box after confirmation. |
| **Copy diagnostics** | Copies status and engine diagnostics JSON to the clipboard. Review before sharing. |
| **Exit** | Cleanly stops the tunnel and exits the tray app. |

### Change server from the tray

Right-click the tray icon → **Change server…**. Fill in:

- **Server address** — VM IP or hostname (not a URL).
- **Port** — default `443`.
- **UUID** — leave blank to keep the currently stored UUID.
- **Reality public key** — leave blank to keep the current public key.
- **Short ID** — hex, 0–16 characters; leave blank to keep the current value.
- **SNI / handshake host** — default `www.microsoft.com`; must match the server's `--sni`.
- **Flow** — default `xtls-rprx-vision`.
- **uTLS fingerprint** — default `chrome`.

Click **Save**. The app validates the values, merges them with the existing DPAPI
secrets (preserving local settings such as the Clash API secret), restarts the
tunnel automatically, and briefly drops active connections. Existing UUID/public
key/short ID values are never displayed; leave their fields blank to keep them.

### Verify routing

With the tray running:

```powershell
# Through the agent's local mixed inbound (sends traffic via the VM by design):
curl.exe -x http://127.0.0.1:1081 https://ifconfig.me

# Direct path (should show your normal network egress unless that host was learned/forced):
curl.exe https://ifconfig.me
```

- The first request should show the VM's public IP.
- Unblocked sites should stay direct; blocked sites should be learned into
  `networks/<network-key>.json` and `rules/<network-key>.json` and then load through
  the VM.
- Use **Copy diagnostics** or **Open records folder** to inspect the current state,
  network profile, and blocked host list.

The local mixed proxy port is `127.0.0.1:1081` and the Clash API port is
`127.0.0.1:9090` by default; both can be changed in `config.json` (see
[Runtime files, logs, and data](#runtime-files-logs-and-data)).

---

## Autostart at logon

The helper script `deploy\windows\install_task.ps1` registers a Windows Task
Scheduler task named `ProxyGateway` that starts the app at current-user logon with
the highest privileges (so no UAC prompt appears at logon).

Run **once from an elevated PowerShell**:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -ExePath "C:\Tools\ProxyGateway\proxy-agent.exe"
```

- If `-ExePath` is omitted, it defaults to `dist\proxy-agent.exe` relative to the
  repository.
- Useful options: `-WhatIf` (preview without changing Task Scheduler), `-User`
  (logon account/trigger), `-Arguments` (extra app arguments), and `-Uninstall`
  (remove the task).
- The task is idempotent (`Register-ScheduledTask -Force`), restarts up to 3 times
  at 1-minute intervals on failure, has no execution time limit, and starts on
  battery power.
- Learning data lives in the user's `%LOCALAPPDATA%\ProxyGateway`, so learned rules
  persist across reboots and task restarts.

To remove the task later:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -Uninstall
```

---

## Change, rotate, or replace the server

### Rotate keys/UUID/short_id on the existing VM

Re-run the provisioning script with `--rotate` (copy the bundle files back to the
VM if you removed `/tmp/vm-setup`):

```bash
sudo bash /tmp/vm-setup/setup.sh --rotate --public-ip YOUR_VM_IP
# or print current credentials without changing anything:
sudo bash /tmp/vm-setup/setup.sh --print-creds
```

Rotation changes the Reality keypair, UUID, and short_id together; existing clients
stop working immediately. Update the Windows app with the new block:

- Tray: **Change server…** → enter the new UUID, Reality public key, and short ID
  (enter the server address/port again if unchanged is fine; SNI/flow stay the
  same unless you changed them), then **Save**.
- CLI alternative: overwrite your local credentials file with the new block and run
  `py -3.12 -m core.config import <file>` from the repo, then restart the tray app.
  (If the tray is already running, restart it after importing.)

### Change port or SNI

```bash
sudo bash /tmp/vm-setup/setup.sh --port 8443 --public-ip YOUR_VM_IP
sudo bash /tmp/vm-setup/setup.sh --sni www.cloudflare.com
```

- When changing the port, open the new port in the cloud firewall and update the
  port in the tray (**Change server…**) or credentials file. The script opens the
  new port in VM iptables; remove the old rule manually if desired:
  ```bash
  sudo iptables -D INPUT -p tcp --dport 443 -m state --state NEW -j ACCEPT
  sudo netfilter-persistent save
  ```
- When changing SNI, it must match on both sides; update **SNI / handshake host** in
  the tray and save. Use a reachable TLS host that is not blocked on your network.

### Upgrade sing-box on the VM

```bash
sudo bash /tmp/vm-setup/setup.sh --version 1.14.9 --public-ip YOUR_VM_IP
```

The script downloads the pinned release, validates the rendered config, and restarts
the service only if needed. Keep the Windows app's bundled `sing-box.exe` version
compatible with the server when using newer protocol features.

### Switch to a completely different VM

Run the server deployment on the new VM, open its port, and use **Change server…** in
the tray to point at the new address/credentials. Per-network learned host rules are
stored locally on Windows and remain valid.

---

## Build from source

### Prerequisites

- Windows 10/11 x64, Python 3.12, Git.
- The required runtime/test packages:
  ```powershell
  py -3.12 -m venv .venv
  .venv\Scripts\Activate.ps1
  pip install -r requirements.txt
  ```
- For building the one-file executable, install PyInstaller:
  ```powershell
  pip install "pyinstaller>=6"
  ```
- The bundled data-plane binaries from the table in
  [Set up the Windows client](#set-up-the-windows-client) under `client\singbox\`.

### Run tests

The `pytest` suite is **offline** and uses fakes/temp directories; it does not touch
the network or sing-box. Run from the repository root:

```powershell
$env:PYTEST_DEBUG_TEMPROOT = "$env:TEMP\pytest-tmp"
pytest
```

The `PYTEST_DEBUG_TEMPROOT` override avoids Windows temp-directory permission issues
on machines where the default `pytest-of-<user>` directory is locked.

### Build the Windows tray app

```powershell
python deploy\windows\build.py
```

This generates `build\proxy-agent.ico` if missing, runs PyInstaller on
`deploy\windows\proxy-agent.spec`, and produces `dist\proxy-agent.exe` (one-file,
windowless, bundling `client\config.base.json`, `sing-box.exe`, and `wintun.dll`).
The spec embeds `deploy\windows\proxy-agent.manifest` and sets `uac_admin=True`,
which produces the `requireAdministrator` manifest. Close any running tray app
before rebuilding so the output file is not locked.

Smoke-test the built exe (elevated). Because it is a GUI executable, use
`Start-Process -Wait` so PowerShell waits for exit:

```powershell
$p = Start-Process -FilePath .\dist\proxy-agent.exe -ArgumentList '--smoke-seconds','10' -PassThru -Wait
"smoke exit code: $($p.ExitCode)"
```

### Package the server deployment bundle

```powershell
python deploy\release.py
```

This builds `dist\proxy-gateway-server-<version>.zip` from `deploy\vm\` and prints
its SHA-256. It includes only generic files:

- `proxy-gateway-server/README.md` (from `deploy/vm/DEPLOY.md`)
- `proxy-gateway-server/VERSION.txt`
- `proxy-gateway-server/hardening.md`
- `proxy-gateway-server/server.json.tpl`
- `proxy-gateway-server/setup.sh` (executable bit preserved)

It excludes credential/secret files and fails if forbidden paths are added.

### Repository layout

```
core/       agent logic: contracts, network identity, store, prober, ruleset, observer,
            supervisor, engine, config/secrets/DPAPI
ui/         tray, dialogs, autostart task helpers
client/     sing-box config template + gitignored sing-box/wintun binaries
deploy/vm/  server provisioning script, template, hardening notes, deploy guide
deploy/windows/  PyInstaller spec, manifest, build script, install_task.ps1
tools/      diagnose.py (blocking classifier), live_check.py, g4_check.py
tests/      offline unit/integration tests and fakes; live QA scripts under tests/integration/
docs/       implementation guide
```

---

## Testing and diagnostics

### Blocking classifier (`tools/diagnose.py`)

`diagnose.py` probes hosts without needing the tray app. It separates DNS, direct
TCP/TLS/HTTP, and optional SOCKS proxy results and prints verdicts such as
`CLEAN`, `SNI_BLOCKED`, `IP_BLOCKED`, `DNS_POISONED`, `DNS_FAILED`, or `UNKNOWN`.
It is an ordinary (non-elevated) command:

```powershell
python tools\diagnose.py
python tools\diagnose.py --hosts steamcommunity.com,store.epicgames.com
python tools\diagnose.py --json
python tools\diagnose.py --proxy socks5h://127.0.0.1:1081 --timeout 8
```

The default direct probe timeout is 8 seconds and requires a completed TLS
handshake plus at least one byte read; this avoids false positives from firewalls
that complete TCP and then stall. Exit code `0` means the run completed (regardless
of verdict); `2` means usage error.

### Live checks (elevated, real network)

These scripts talk to the real network, real TUN adapter, and your configured VM;
they are intentionally not named `test_*.py` and are never collected by `pytest`.

| Command | Purpose |
|---|---|
| `python tools\live_check.py --out report.json` | Starts the real engine elevated, verifies TUN direct path, agent proxy (`127.0.0.1:1081`), force/never-proxy routing, observer safety, clean shutdown, and adapter removal. |
| `python tests\integration\qa_live.py --out report.json` | Automated live QA: direct vs. learned routing, blocked-host learning, Steam store/CDN checks, simulated VM outage (`vm-down`), corrupt-profile isolation. |
| `python tests\integration\idle_soak.py --duration 1800 --out report.json` | 30-minute idle soak (default) measuring memory/CPU and clean exit of `dist\proxy-agent.exe`. Use a shorter duration only for harness smoke tests. |
| `python tools\g4_check.py --cleanup --out report.json` | Fresh-learning check for a blocked host; `--cleanup` forgets the test host afterward. |
| `python tools\diagnose.py --json` | Network blocking classification report. |

Run the app checks from an **elevated** PowerShell. See
[`tests/integration/README.md`](tests/integration/README.md) for the full matrix
manual steps (second network, hotspot, reboot, Steam login/download) and expected
results.

---

## Runtime files, logs, and data

Everything is stored under `%LOCALAPPDATA%\ProxyGateway` (override with `--root` for
portable/test runs):

| Path | Contents |
|---|---|
| `config.json` | User preferences: `mixed_port` (default 1081), `clash_port` (default 9090), `log_level` (default `info`), plus reserved `fail_closed`. Edit while the app is stopped. |
| `secrets.json` | DPAPI-encrypted credentials blob; no plaintext secrets on disk. |
| `sing-box-runtime.json` | Rendered sing-box config for the current run; **contains secrets** and is regenerated at startup. Protect/never share. |
| `sing-box-runtime.pid` | Runtime process metadata for supervisor hygiene/orphan cleanup. |
| `state.json` | Last runtime state/health summary (includes `clean_shutdown` flag for QA). |
| `networks/<network-key>.json` | Per-network profile: learned hosts, whitelist, metadata (SSID/gateway MAC/subnet shape is hashed into the key). |
| `networks/corrupt/` | Any unreadable/invalid profile moved aside for safety, so one corrupt network file cannot break others. |
| `rules/<network-key>.json` | Generated sing-box rule set for the current network; rewritten as hosts are learned or manual overrides change. |
| `logs/agent.log` | Rotating agent log (5 files × 2 MB). |
| `logs/sing-box.log` | sing-box process log output (rotating). |

Notes:

- Network keys are derived from connection type, SSID (Wi-Fi), gateway MAC, and
  subnet, so the same IP range on two different networks does not share a profile.
  Settings/rules are isolated per network.
- The runtime config is written atomically; the app never logs secret values.
- To erase learned data for a single network: exit the app, back up/delete that
  network's `networks/<key>.json` and `rules/<key>.json`, then restart.
- To reset everything: exit the app and remove `%LOCALAPPDATA%\ProxyGateway` (this
  also removes `secrets.json`, so re-import credentials afterward).

---

## Troubleshooting

### App / tray

| Symptom | Checks and fix |
|---|---|
| App exits immediately with code 2; dialog says credentials not imported | Run `py -3.12 -m core.config import <credentials-file>` from a repository checkout, then start the app again. |
| UAC prompt or access denied creating TUN | The app needs administrator elevation; double-click `proxy-agent.exe` and accept UAC, or run `python main.py` from an elevated terminal. Check Task Scheduler if using autostart. |
| Second launch does nothing | Expected: single-instance guard exits quietly when an agent is already running. Check the tray/notification area. |
| Tray icon red (`vm-down`) | The client cannot reach the VM tunnel. Verify TCP reachability to the VM port from the client, cloud firewall, VM iptables, `systemctl status sing-box`, and that SNI/port match. Unblocked sites should still work direct. |
| Tray icon dark red (`error`) | Inspect `logs\agent.log` and `logs\sing-box.log`; use **Copy diagnostics**. |
| A blocked site still fails | First request may fail while direct probe runs (8 s timeout). Wait/reload; check `networks/<key>.json` and `rules/<key>.json`; try **Force-proxy domain…**; check `logs\agent.log`. |
| A site is incorrectly proxied/slow | Tray → **Never proxy domain…**, or edit/remove the entry in that network's profile/rule file while stopped. |
| `pytest` fails with `Access is denied` under temp | Set `$env:PYTEST_DEBUG_TEMPROOT = "$env:TEMP\pytest-tmp"` before running tests. |
| Port conflict on 1081 or 9090 | Change `mixed_port` / `clash_port` in `config.json` while the app is stopped, then restart. |

### Server / tunnel auth

| Symptom | Checks and fix |
|---|---|
| Client connection times out, TCP port check times out | Cloud firewall/security list does not allow the port, or VM iptables rule is missing/not above `REJECT`. Check both layers on the VM (`sudo iptables -S INPUT`). |
| TCP connects but TLS/auth fails | `uuid`, `public_key`, `short_id`, `sni`, or `flow` do not match `/etc/sing-box/state.env`. Use **Change server…** with the latest credentials or re-import the saved credentials block; after `--rotate`, old values are invalid. |
| `reality:` errors in client/server logs | Client SNI must equal the server's `sni`, and `public_key` must be from the current keypair. Re-check after rotation. |
| `store.epicgames.com` returns 403 via curl through the tunnel | Cloudflare JS challenge for non-browser clients; real browsers/webviews complete it. Confirm with another site such as `steamcommunity.com` or use a real browser. |
| `--vcn` fails on the VM | It requires OCI CLI on PATH and an explicit `--seclist-ocid`; otherwise open the port manually in the cloud console. Remember the provider API replaces the whole ingress list, so include existing rules. |
| `setup.sh` fails validation | Check flags: port must be 1–65535, SNI must be a valid hostname, version must be `X.Y.Z`, and `--seclist-ocid` is required with `--vcn`. Re-run with `--help`. |

### Updating / rotating keys after exposure

If the credentials block or VM is compromised, rotate immediately on the VM
(`sudo bash /tmp/vm-setup/setup.sh --rotate`), update the Windows app via
**Change server…** with the new values, and review server logs/hardening. Rotating
invalidates all clients immediately.

---

## Security checklist

- Never commit `credentials.txt`, `secrets.json`, private keys, `.pem`/`.key` files,
  or `.env` files; the repository's `.gitignore` blocks them. Keep credentials
  outside the repo and delete temporary copies after import.
- Release artifacts contain no credentials or owner-specific values. Verify release
  checksums from the GitHub release page and the bundled binary hashes above.
- Keep the VM exposed only on the required inbound port (default TCP 443, SSH as
  needed) and use `--hardening` (or your own equivalent) for SSH/fail2ban.
- `secrets.json` is DPAPI-protected per Windows user/machine; `sing-box-runtime.json`
  contains secrets and is written to the user's local app data — do not copy/share
  it or logs without review.
- The tray app runs with administrator privileges by design (TUN creation); run it
  from trusted locations only, and use **Copy diagnostics**/logs with care.
- If you stop using the project, remove the scheduled task, delete local app data,
  and tear down/rotate the VM credentials.

---

## Updating and uninstalling

- **Update the Windows app:** stop the tray app, replace `proxy-agent.exe` with the
  new release (keep the same folder path if using the scheduled task), and start it.
  Existing `%LOCALAPPDATA%\ProxyGateway` profiles/secrets remain in place.
- **Remove autostart:** elevated PowerShell:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -Uninstall
  ```
- **Remove the client app:** exit the tray, delete the app folder, and optionally
  remove `%LOCALAPPDATA%\ProxyGateway` to delete all local profiles and encrypted
  credentials.
- **Decommission the server:** stop/disable `sing-box.service` on the VM, close the
  inbound port in the cloud firewall, and revoke/delete the VM as appropriate.
