# deploy/vm — Oracle `Tunnel` VM (VLESS + Reality endpoint)

Everything needed to provision, verify, re-key and re-open the Oracle Cloud VM
that carries proxied traffic for the Proxy Gateway.

| Item | Value |
|---|---|
| VM | `Tunnel`, `VM.Standard.E2.1.Micro` (1/8 OCPU, 956 MB RAM), me-example-1 |
| Public IP | `203.0.113.10` (private `10.0.0.10`) |
| OS | Ubuntu 22.04.5 LTS, x86_64 (kernel 6.8.0-1071-oracle after upgrade) |
| SSH | alias `tunnel-vm` → `ubuntu@203.0.113.10`, key `~/.ssh/id_ed25519` (never in repo) |
| Inbound | **VLESS + Reality**, TCP **443**, flow `xtls-rprx-vision`, uTLS `chrome` (client side) |
| Handshake SNI | `www.microsoft.com` (verified CLEAN on Campus-WiFi; alternates `www.cloudflare.com`, `www.google.com`) |
| Server | `sing-box 1.14.9` at `/usr/local/bin/sing-box`, unit `sing-box.service`, config `/etc/sing-box/config.json` |
| Congestion control | BBR + fq (`/etc/sysctl.d/99-proxy.conf`) |
| VCN | `Proxy-VCN`, security list `<SECLIST_OCID>` |

## Files in this directory

| File | Purpose |
|---|---|
| `setup.sh` | **Idempotent** provisioning script run on the VM as root (A1 iptables + optional VCN, A2 BBR + sing-box, A3 keys/config/systemd, optional A5 hardening). Safe to re-run; keeps keys unless `--rotate`. |
| `server.json.tpl` | sing-box server config template with `{{PORT}}`, `{{UUID}}`, `{{SNI}}`, `{{PRIVATE_KEY}}`, `{{SHORT_ID}}` placeholders. Rendered by `setup.sh`. |
| `hardening.md` | SSH/fail2ban/firewall hardening notes + verification commands. |
| `DEPLOY.md` | Standalone deployment guide packaged into the GitHub release server bundle (generic, no owner-specific details). |
| `credentials.txt` | **SECRET, gitignored** (`**/credentials*`). Final credentials of the live VM, `key=value` lines: `ip`, `port`, `uuid`, `public_key`, `short_id`, `sni`, `sing_box_version`, plus `protocol`, `transport`, `flow`, `security`, `utls_fingerprint`. Never commit; never paste into tickets/logs. |
| `README.md` | This file (internal notes for the original VM). |

Client side (Lane B) consumes `credentials.txt` as-is. The matching sing-box
client outbound is:

```json
{
  "type": "vless", "tag": "vm", "server": "<ip>", "server_port": <port>,
  "uuid": "<uuid>", "flow": "xtls-rprx-vision",
  "tls": {
    "enabled": true, "server_name": "<sni>",
    "utls": { "enabled": true, "fingerprint": "chrome" },
    "reality": { "enabled": true, "public_key": "<public_key>", "short_id": "<short_id>" }
  }
}
```

## Reprovison from scratch (existing VM, wiped or fresh Ubuntu 22.04 x86_64)

Prereqs on the laptop: working `ssh tunnel-vm` key login, OCI CLI
(`~/bin/oci.exe`, profile `DEFAULT`, region `me-example-1`).
Run all "from the laptop" blocks in PowerShell from the repo root.

### 1. Open TCP 443 in the VCN security list (once per VCN)

The `update` call **replaces** the entire ingress list, so fetch, append, send
back the complete array. Either let `setup.sh --vcn` do it on a host that has
the OCI CLI, or do it manually:

```powershell
# snapshot current rules
& "$env:USERPROFILE\bin\oci.exe" network security-list get `
  --security-list-id <SECLIST_OCID> `
  --output json | Out-File -Encoding utf8 "$env:TEMP\sl_full.json"
(Get-Content "$env:TEMP\sl_full.json" -Raw | ConvertFrom-Json).data.'ingress-security-rules' | ConvertTo-Json -Depth 6

# build the new complete list: the 3 existing rules + TCP 443 from 0.0.0.0/0
$json = @'
[
  {"protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isStateless":false,"tcpOptions":{"destinationPortRange":{"min":22,"max":22}}},
  {"protocol":"1","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isStateless":false,"icmpOptions":{"type":3,"code":4}},
  {"protocol":"1","source":"10.0.0.0/16","sourceType":"CIDR_BLOCK","isStateless":false,"icmpOptions":{"type":3}},
  {"protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isStateless":false,"description":"sing-box VLESS Reality","tcpOptions":{"destinationPortRange":{"min":443,"max":443}}}
]
'@
$p = Join-Path $env:TEMP "sl_new_ingress.json"
[System.IO.File]::WriteAllText($p, $json, (New-Object System.Text.UTF8Encoding($false)))
& "$env:USERPROFILE\bin\oci.exe" network security-list update `
  --security-list-id <SECLIST_OCID> `
  --ingress-security-rules ("file://" + $p) --force --output json | Out-Null

# verify: 4 rules, TCP 443 present
$j = & "$env:USERPROFILE\bin\oci.exe" network security-list get `
  --security-list-id <SECLIST_OCID> --output json | ConvertFrom-Json
$j.data.'ingress-security-rules' | ConvertTo-Json -Depth 6
```

(In the browser console the same thing is Security List → Add Ingress Rule →
Source `0.0.0.0/0`, IP Protocol TCP, Destination Port Range `443`, stateless off.
The OCI CLI rejects `--query` with dashed names under PowerShell; parse the full
JSON instead or use `setup.sh --vcn` under bash.)

### 2. Copy `setup.sh` + template to the VM and run it

```powershell
ssh tunnel-vm "mkdir -p /tmp/vm-setup && chmod 700 /tmp/vm-setup"
scp deploy/vm/setup.sh deploy/vm/server.json.tpl tunnel-vm:/tmp/vm-setup/
ssh tunnel-vm "sudo bash /tmp/vm-setup/setup.sh --hardening"
```

What the script does, in order (each step skips work already done):

1. **iptables** — if `ACCEPT tcp/443 NEW` is missing, inserts it just above the
   first `REJECT`/`DROP` in `INPUT`; installs `iptables-persistent` if needed;
   `netfilter-persistent save`; asserts 443 is in `/etc/iptables/rules.v4`.
2. **sysctl** — writes `/etc/sysctl.d/99-proxy.conf` (`fq` + `bbr`) and applies.
3. **sing-box** — downloads pinned `v1.14.9` linux-amd64 tarball from GitHub
   releases if `/usr/local/bin/sing-box` is missing or a different version.
4. **state** — generates Reality keypair (`sing-box generate reality-keypair`),
   UUID (`sing-box generate uuid`) and 8-hex `short_id` (`openssl rand -hex 4`)
   on first run; stores them in `/etc/sing-box/state.env` (0600). Re-runs reuse
   them.
5. **config** — renders `/etc/sing-box/config.json` (0600) from
   `server.json.tpl`, runs `sing-box check`.
6. **systemd** — writes `/etc/systemd/system/sing-box.service` if changed
   (`Restart=on-failure`, `RestartSec=3`, `NoNewPrivileges=true`,
   `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`), enables and
   restarts only when the config changed.
7. **hardening** (with `--hardening`) — § hardening below.
8. Prints the credentials block at the end.

Flags: `--vcn --seclist-ocid OCID` (also open the VCN security list, needs
`oci` CLI on PATH), `--hardening` (sshd drop-in + fail2ban), `--rotate` (new
keypair + UUID + short_id, restarts service), `--sni HOST`, `--port N`,
`--public-ip IP` (address printed in credentials; auto-detected when omitted),
`--version X.Y.Z`, `--tpl PATH`, `--creds-out PATH`, `--print-creds` (print
current credentials only), `--help`.

### 3. Collect credentials into `deploy/vm/credentials.txt`

```powershell
ssh tunnel-vm "sudo bash /tmp/vm-setup/setup.sh --print-creds"
```

Paste the `key=value` block into `deploy/vm/credentials.txt` (or pass
`--creds-out /tmp/vm-setup/creds.txt` and copy that back, then delete it on the
VM). Confirm git ignores it:

```powershell
git check-ignore -v deploy/vm/credentials.txt
```

Clean up the VM temp dir (it holds the rendered credentials if you used
`--creds-out`):

```powershell
ssh tunnel-vm "sudo rm -rf /tmp/vm-setup"
```

### 4. Verify on the VM

```powershell
ssh tunnel-vm "sing-box version | head -1; sudo sing-box check -c /etc/sing-box/config.json && echo CHECK_OK"
ssh tunnel-vm "systemctl is-enabled sing-box; systemctl is-active sing-box; sudo ss -tlnp | grep ':443 '"
ssh tunnel-vm "sudo journalctl -u sing-box -n 10 --no-pager"     # expect 'tcp server started at [::]:443', no errors
ssh tunnel-vm "sudo iptables -S INPUT; sysctl -n net.ipv4.tcp_congestion_control net.core.default_qdisc"
```

### 5. Gate G2 — throwaway client from Campus-WiFi (laptop)

Uses a temporary sing-box client in `%TEMP%` (never in the repo, no app code).
The credentials below are placeholders — read the real ones from
`deploy/vm/credentials.txt` (ip, port, uuid, public_key, short_id, sni).

```powershell
# a) fetch the matching sing-box Windows client into %TEMP%
$d = "$env:TEMP\sb-g2"; New-Item -ItemType Directory -Force -Path $d | Out-Null
Invoke-WebRequest -Uri "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip" -OutFile "$d\sb.zip"
Expand-Archive -Path "$d\sb.zip" -DestinationPath $d -Force
$exe = (Get-ChildItem $d -Recurse -Filter sing-box.exe | Select-Object -First 1).FullName

# b) throwaway client config: socks 127.0.0.1:1081 -> vless+reality to the VM
$cfg = @'
{
  "log": { "level": "info", "timestamp": true },
  "inbounds": [ { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1081 } ],
  "outbounds": [ {
    "type": "vless", "tag": "vm", "server": "<ip>", "server_port": <port>,
    "uuid": "<uuid>", "flow": "xtls-rprx-vision",
    "tls": { "enabled": true, "server_name": "<sni>", "utls": { "enabled": true, "fingerprint": "chrome" },
      "reality": { "enabled": true, "public_key": "<public_key>", "short_id": "<short_id>" } }
  } ]
}
'@
[System.IO.File]::WriteAllText("$d\client.json", $cfg, (New-Object System.Text.UTF8Encoding($false)))
& $exe check -c "$d\client.json"          # exit 0

# c) run it in the background
$p = Start-Process -FilePath $exe -ArgumentList "run","-c","$d\client.json" -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput "$d\out.log" -RedirectStandardError "$d\err.log"
Start-Sleep -Seconds 3

# d) checks
curl.exe -s --max-time 15 -x socks5h://127.0.0.1:1081 https://ifconfig.me                          # -> 203.0.113.10
curl.exe -s -o NUL -w "%{http_code} %{time_total}s`n" --max-time 25 -x socks5h://127.0.0.1:1081 https://store.epicgames.com/
curl.exe -s -o NUL -w "%{http_code} %{time_total}s`n" --max-time 6 https://store.epicgames.com/    # control: 000 (still blocked)
curl.exe -s -o NUL -w "%{http_code} %{time_total}s`n" --max-time 15 -x socks5h://127.0.0.1:1081 https://steamcommunity.com/
curl.exe -s -o NUL -w "%{http_code} %{time_total}s`n" --max-time 25 -x socks5h://127.0.0.1:1081 https://store.steampowered.com/
curl.exe -s -x socks5h://127.0.0.1:1081 -o NUL -w "total=%{time_total}s tls=%{time_appconnect}s`n" --max-time 15 https://ifconfig.me

# e) tear down
Stop-Process -Id $p.Id -Force
Remove-Item -Recurse -Force $d
```

Recorded results for the live VM (2026-12-17, Campus-WiFi, sing-box 1.14.9,
port 443, SNI `www.microsoft.com`):

| Check | Result |
|---|---|
| TCP 443 to 203.0.113.10 | connects (was timeout before A1; with no listener it returns RST/refused, i.e. both firewalls open) |
| `ifconfig.me` via tunnel | **203.0.113.10** |
| `steamcommunity.com/` via tunnel | **200**, ~1.1–1.6 s |
| `store.steampowered.com/` via tunnel | **200**, ~1.4 s (first cold request 3.6 s) |
| `help.steampowered.com/`, `checkout.steampowered.com/` | 302 |
| `launcher.epicgames.com/` | 200 |
| `store.epicgames.com/` via tunnel | **403** `CF-Mitigated: challenge` (Cloudflare managed JS challenge, ~1.0 s; CF-RAY `DXB`, challenge page shows the VM IP). Same 403 when curled from the VM itself; headless Edge is also challenged. Real browser/Steam webview executes the JS and gets the store page. Not 000, real edge response. |
| control: direct `store.epicgames.com/` | **000** after 6.0 s timeout (still blocked) |
| control: direct `api.steampowered.com/` | 000 after 6.0 s |
| RTT laptop ↔ VM TCP :22 | 47 ms (median of 3; one 88 ms) |
| Fresh HTTPS request through tunnel (`ifconfig.me`) | **0.82–0.98 s** total, TLS handshake `time_appconnect` ~0.53–0.72 s |
| Rough throughput through tunnel (5 MB, speed.cloudflare.com) | **0.94–1.09 MB/s (~7–9 Mbps)** — CPU-bound on the 1/8-OCPU micro shape; fine for store pages/API, CDN traffic stays direct |
| TLS probe with SNI `www.microsoft.com` to :443 (no Reality creds) | TLS 1.3 handshake OK in ~199 ms, 2478-byte cert (Reality fallback to the real site works) |

## Rotate keys / UUID / short_id

Rotation invalidates every existing client immediately (reality `public_key`,
`uuid` and `short_id` all change; the SNI and port stay). Existing connections
drop when sing-box restarts.

```powershell
scp deploy/vm/setup.sh deploy/vm/server.json.tpl tunnel-vm:/tmp/vm-setup/
ssh tunnel-vm "sudo bash /tmp/vm-setup/setup.sh --rotate --creds-out /tmp/vm-setup/creds.txt"
ssh tunnel-vm "sudo cat /tmp/vm-setup/creds.txt"        # copy into deploy/vm/credentials.txt
ssh tunnel-vm "sudo rm -rf /tmp/vm-setup"
```

Then re-run the G2 recipe above with the new values (and update the app's
`secrets.json` / Lane B config). `--rotate` only touches `/etc/sing-box/state.env`
+ `config.json` and restarts `sing-box`; everything else is a no-op.

Change only the handshake SNI (e.g. if the gateway starts blocking the
Microsoft name) or the port:

```bash
sudo bash /tmp/vm-setup/setup.sh --rotate --sni www.cloudflare.com   # alternates: www.cloudflare.com, www.google.com
sudo bash /tmp/vm-setup/setup.sh --port 8443                          # also reopen both firewalls for 8443 (below)
```

After changing SNI, update `sni` in `credentials.txt` and re-run G2.

## Open firewall / add a port (e.g. 8443 fallback)

TCP 443 worked from Campus-WiFi, so 8443 is **not** in use. If 443 ever gets
filtered on a network, switch with the same two layers:

1. **VM iptables** — run `sudo bash setup.sh --port 8443` (inserts the ACCEPT
   for 8443 above the REJECT, persists it, re-renders config, restarts
   sing-box). To drop the old port: `sudo iptables -D INPUT -p tcp --dport 443 -m state --state NEW -j ACCEPT && sudo netfilter-persistent save`.
2. **VCN security list** — run `setup.sh --vcn --port 8443` on a host with the
   OCI CLI, or repeat the manual `oci network security-list update` from
   step 1 with the port range `8443-8443` **added to the existing rules** (never
   send only the new rule — update replaces the list).
3. Update `port=` in `credentials.txt`, re-run G2.

Quick reachability probe from the laptop before blaming the tunnel:

```powershell
python -c "import socket,time; t=time.time(); s=socket.create_connection(('203.0.113.10',443),timeout=6); print('open %.0f ms'%((time.time()-t)*1000)); s.close()"
```

- **timeout** → one of the two firewall layers is closed (VCN rule missing, or
  iptables rule not above the REJECT / not persisted).
- **refused (RST)** after ~2 s → firewalls are open, nothing is listening on the
  VM: `systemctl status sing-box`, `journalctl -u sing-box -n 30`.
- **TLS handshake with the SNI succeeds** but the client fails auth → wrong
  `uuid` / `public_key` / `short_id` / `sni` in the client config, or
  `flow` missing (`xtls-rprx-vision` required on both sides).
- Client logs `reality: ...` errors → `server_name` must equal `sni`, and
  `public_key` must be the one from the current `state.env` (after `--rotate`
  the old key is dead).
- `store.epicgames.com` returns 403 through the tunnel → Cloudflare bot
  challenge for non-browser clients; check with `steamcommunity.com` (expect
  200) or a real browser.

## Handy on-VM paths

| Path | Content |
|---|---|
| `/usr/local/bin/sing-box` | sing-box 1.14.9 binary |
| `/etc/systemd/system/sing-box.service` | systemd unit |
| `/etc/sing-box/config.json` | rendered server config (0600, private key inside) |
| `/etc/sing-box/state.env` | UUID / keys / short_id / SNI / port for idempotent re-runs (0600) |
| `/etc/iptables/rules.v4` | persisted iptables (includes TCP 443 ACCEPT) |
| `/etc/sysctl.d/99-proxy.conf` | `fq` + `bbr` |
| `/etc/ssh/sshd_config.d/99-hardening.conf` | SSH hardening drop-in |
| `/etc/fail2ban/jail.d/sshd.local` | fail2ban sshd jail |

See `hardening.md` for the security details and `CHECKLIST.md` (Wave 1 ·
Lane A) for the acceptance items.
