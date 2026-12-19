# Proxy Gateway — server-side deployment guide (VLESS + Reality)

This package provisions a small Linux VM as the private exit node ("target
server") for the Proxy Gateway Windows tray app. It installs
[sing-box](https://sing-box.sagernet.org) with a **VLESS + Reality** inbound on
TCP 443, enables BBR, generates the Reality keypair / UUID / short ID, and
prints the credentials block you enter in the tray app.

Only proxied traffic goes through this VM; everything else stays direct on the
Windows PC. You need:

- an Ubuntu 22.04 or 24.04 VM (x86_64 or arm64) with root/sudo access and a
  public IPv4 address;
- one open TCP port (default **443**) in your cloud provider's firewall /
  security list;
- the files in this package:

| File | Purpose |
|---|---|
| `setup.sh` | Idempotent provisioning script (run as root on the VM). |
| `server.json.tpl` | sing-box server config template filled by `setup.sh`. |
| `hardening.md` | Optional SSH / fail2ban hardening details and checks. |
| `DEPLOY.md` | This guide. |

## 1. Copy the files to the VM

From your workstation:

```bash
scp setup.sh server.json.tpl hardening.md ubuntu@YOUR_VM_IP:/tmp/vm-setup/
```

## 2. Open the port

In your cloud console (or CLI), add an ingress rule allowing **TCP 443** from
`0.0.0.0/0`. On Oracle Cloud this is the VCN security list; on AWS the security
group; on other providers the firewall/security list.

`setup.sh` also opens the port in the VM's own `iptables` and persists it with
`netfilter-persistent`.

## 3. Run the provisioning script

```bash
ssh ubuntu@YOUR_VM_IP
sudo bash /tmp/vm-setup/setup.sh --public-ip YOUR_VM_IP --hardening
```

The script prints a credentials block at the end (and can also write it with
`--creds-out /root/credentials.txt`):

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

Keep this block secret: anyone with these values can use your VM as a proxy.
The private key never leaves the VM (`/etc/sing-box/state.env`, mode 0600).

### Options

| Flag | Meaning |
|---|---|
| `--public-ip IP` | Address printed in the credentials (auto-detected when omitted). |
| `--port N` | Listening port (default `443`); also opened in iptables. |
| `--sni HOST` | Reality handshake host (default `www.microsoft.com`). Use a reachable TLS site that is not blocked on your network (e.g. `www.cloudflare.com`, `www.google.com`). |
| `--version X.Y.Z` | sing-box release to install (default `1.14.9`). |
| `--rotate` | Generate a new Reality keypair, UUID and short_id, re-render config and restart. |
| `--hardening` | Disable SSH password/root login and install fail2ban. |
| `--creds-out PATH` | Also write the credentials block to `PATH` (mode 0600). |
| `--print-creds` | Print the current credentials without changing anything. |
| `--vcn --seclist-ocid OCID` | Oracle only: append the port to a VCN security list using the OCI CLI (needs `oci` installed on the VM). |

The script is safe to re-run: keys and UUID are reused unless `--rotate` is
passed, and a changed template/port/SNI re-renders the config and restarts the
service.

## 4. Verify on the VM

```bash
sing-box version | head -1
sudo sing-box check -c /etc/sing-box/config.json && echo CHECK_OK
systemctl status sing-box --no-pager
sudo ss -tlnp | grep ':443 '
sudo iptables -S INPUT
sysctl -n net.ipv4.tcp_congestion_control net.core.default_qdisc
```

Expected: `CHECK_OK`, service `active (running)`, a listener on `[::]:443`,
an `ACCEPT tcp/443` rule above any `REJECT`, and `bbr` + `fq`.

## 5. Point the Windows tray app at this server

Right-click the Proxy Gateway tray icon → **Change server…** and enter:

- the VM address and port from the credentials block;
- the UUID, Reality public key and short ID (leave a field blank to keep the
  currently stored value);
- the SNI (must match the server's `--sni`), flow and uTLS fingerprint.

Click **Save**. The app encrypts the new credentials with Windows DPAPI and
restarts the tunnel automatically. No files need to be edited by hand.

Advanced/CLI alternative: save the credentials block as `credentials.txt` and
run `python -m core.config import credentials.txt` from the repository, then
restart the tray app.

## Rotating keys or changing the SNI / port

```bash
sudo bash /tmp/vm-setup/setup.sh --rotate
```

The new block invalidates every existing client. Re-run `--print-creds`, then
update the tray app via **Change server…**.

If you change `--port` or `--sni` without `--rotate`, include the same flags
together with any existing ones so the rendered config keeps them:

```bash
sudo bash /tmp/vm-setup/setup.sh --port 8443 --public-ip YOUR_VM_IP
```

When changing the port, also open it in the cloud firewall and (optionally)
remove the old rule from iptables:

```bash
sudo iptables -D INPUT -p tcp --dport 443 -m state --state NEW -j ACCEPT
sudo netfilter-persistent save
```

## Upgrading sing-box

```bash
sudo bash /tmp/vm-setup/setup.sh --version 1.14.9
```

The script downloads the pinned release from GitHub, checks the resulting
config, and restarts `sing-box` only if needed.

## Files created on the VM

| Path | Content |
|---|---|
| `/usr/local/bin/sing-box` | sing-box binary. |
| `/etc/systemd/system/sing-box.service` | systemd unit (runs as root with `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`). |
| `/etc/sing-box/config.json` | Rendered server config (mode 0600, contains the private key). |
| `/etc/sing-box/state.env` | UUID / Reality keys / short_id / SNI / port for idempotent re-runs (mode 0600). |
| `/etc/iptables/rules.v4` | Persisted iptables rules. |
| `/etc/sysctl.d/99-proxy.conf` | `fq` + `bbr` congestion control. |
| `/etc/ssh/sshd_config.d/99-hardening.conf` | SSH hardening (with `--hardening`). |
| `/etc/fail2ban/jail.d/sshd.local` | fail2ban sshd jail (with `--hardening`). |

## Troubleshooting

- **Connection times out from the client** — the port is not open in one of the
  two firewall layers (cloud security list or VM iptables). Check the VM
  `iptables -S INPUT` rule order and the provider firewall.
- **Connection refused** — firewalls are open but sing-box is not listening:
  `systemctl status sing-box` and `sudo journalctl -u sing-box -n 50`.
- **TLS handshake succeeds but the client fails auth** — `uuid`, `public_key`,
  `short_id` or `sni` in the client do not match `/etc/sing-box/state.env`, or
  `flow` is missing (`xtls-rprx-vision` must match on both sides).
- **`reality: ...` errors in client logs** — the client SNI must equal the
  server's `sni`, and `public_key` must be the one from the current keypair.
- **`--vcn` fails** — it requires the OCI CLI on the VM and an explicit
  `--seclist-ocid`; otherwise open the port manually in the cloud console.
