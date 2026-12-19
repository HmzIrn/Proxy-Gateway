# VM hardening — OpenSSH + fail2ban + firewall (VLESS/Reality host)

Applied 2026-12-17 by Lane A. Everything here is reproducible with
`sudo bash setup.sh --hardening` (idempotent; the script writes the same files
and only reloads a service when a file changed).

## 1. Firewall: two layers, both required

Oracle blocks traffic in **two** independent places. A port is reachable only
when it is open in both.

| Layer | Where | State after provisioning |
|---|---|---|
| Cloud security list / firewall | e.g. Oracle VCN security list, AWS security group | ingress TCP 22, TCP 443, ICMP from `0.0.0.0/0` as required — stateless=false |
| Instance iptables | `/etc/iptables/rules.v4` (iptables-persistent) | `INPUT`: ESTABLISHED/RELATED, ICMP, lo, TCP 22 NEW, **TCP 443 NEW**, then `REJECT --reject-with icmp-host-prohibited` |

Notes:

- Oracle `oci network security-list update --ingress-security-rules` **replaces
  the whole list**. Always `get` first, append, send the complete array back
  (`setup.sh --vcn --seclist-ocid <ocid>` does this, and verifies with a fresh
  `get`). On other providers open the port in the cloud console/CLI.
- The iptables rule was inserted **above** the trailing `REJECT` (position 5
  when 22 is position 4), then saved with `netfilter-persistent save`. It
  survives reboot (verified: rebooted after provisioning; rules, listener and
  services all came back).
- Host listeners after hardening: sshd `:22` (v4+v6), sing-box `*:443`,
  systemd-resolved `127.0.0.53:53` only. `rpcbind` (port 111) was listening on
  0.0.0.0 but blocked by the REJECT; disabled with
  `systemctl disable --now rpcbind.socket rpcbind`.

## 2. SSH (`sshd`)

Ubuntu cloud images already ship `/etc/ssh/sshd_config.d/60-cloudimg-settings.conf`
with `PasswordAuthentication no`. To make the policy explicit and independent of
cloud-init defaults, Lane A added `/etc/ssh/sshd_config.d/99-hardening.conf`:

```
# Proxy Gateway Lane A hardening (see deploy/vm/hardening.md)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
```

Why a `99-` drop-in: sshd uses the **first** value it reads, and includes
`sshd_config.d/*.conf` in lexical order, so `99-hardening.conf` is evaluated
before the other drop-ins and wins. Key-based login for the admin user is untouched
(`PubkeyAuthentication yes`); keep the private key on your workstation and never
copy it into the repository.

Applied safely:

```bash
sudo sshd -t && sudo systemctl reload ssh      # config test first; reload, not restart
```

Verified effective values (`sudo sshd -T`):

```
maxauthtries 3
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
x11forwarding no
```

Lockout rule: keep the current SSH session open, open a **new** session to
confirm key login still works, only then close the old one.

## 3. fail2ban

Installed from Ubuntu jammy (`0.11.2-6`), enabled at boot, jail for sshd:

`/etc/fail2ban/jail.d/sshd.local`

```
[sshd]
enabled = true
backend = systemd
port = ssh
maxretry = 5
findtime = 10m
bantime = 1h
```

Verify:

```bash
systemctl is-active fail2ban                    # active
sudo fail2ban-client status sshd                # Status for the jail: sshd, Currently banned: 0
```

Because `PasswordAuthentication no` is set, brute-force surface is already
minimal; the jail is defence in depth (and catches key-guessing noise).

## 4. Other host hygiene

- `apt update && apt upgrade -y` run; the pending kernel upgrade
  (`6.8.0-1071-oracle`) was applied by a reboot during verification.
- BBR + fq persisted in `/etc/sysctl.d/99-proxy.conf`
  (`net.core.default_qdisc=fq`, `net.ipv4.tcp_congestion_control=bbr`) —
  performance, not security: `sysctl -n net.ipv4.tcp_congestion_control` → `bbr`.
- sing-box runs as a hardened systemd unit: `NoNewPrivileges=true`,
  `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`,
  `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`, `Restart=on-failure`,
  `RestartSec=3`.
- Secrets on the VM live only in `/etc/sing-box/` (dir `0700`): `config.json`
  (`0600`, contains the Reality private key and UUID) and `state.env` (`0600`,
  key/value state used for idempotent re-runs and rotation). Never commit the
  credentials block; keep only one protected copy if you need it.

## 5. Not done / out of scope

- No change of the SSH port (22 stays open to 0.0.0.0/0 in both layers, as
  before).
- No `ufw` — the existing iptables REJECT policy is the host firewall; adding
  ufw on top risks fighting `netfilter-persistent`.
- No automatic OS updates beyond Ubuntu's stock `unattended-upgrades`
  (already installed/enabled on the image).
- No IPv6: the instance has no public IPv6; sing-box listens on `[::]:443`
  dual-stack but only IPv4 is routed to it.

## 6. Verify it yourself (from your workstation)

```bash
ssh YOUR_USER@YOUR_VM_IP "sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication|maxauthtries) '"
ssh YOUR_USER@YOUR_VM_IP "systemctl is-active fail2ban; sudo fail2ban-client status sshd | grep -E 'Currently|Total'"
ssh YOUR_USER@YOUR_VM_IP "sudo iptables -S INPUT; sudo ss -tlnp"
python -c "import socket; s=socket.create_connection(('YOUR_VM_IP',443),timeout=5); print('443 tcp ok'); s.close()"
```
