#!/usr/bin/env bash
# =============================================================================
# deploy/vm/setup.sh — idempotent provisioning for the Oracle "Tunnel" VM
# =============================================================================
# Target: Ubuntu 22.04 x86_64 (Oracle VM.Standard.E2.1.Micro, 956 MB RAM), root.
#
# Every step is safe to re-run. Nothing is regenerated unless --rotate is given.
#
#   [A1] iptables: ACCEPT tcp/<port> NEW above the REJECT, persisted
#                  (iptables-persistent / netfilter-persistent)
#   [A1] VCN security list: append tcp/<port> ingress from 0.0.0.0/0
#                  (opt-in: --vcn, needs the OCI CLI on PATH)
#   [A2] BBR + fq via /etc/sysctl.d/99-proxy.conf
#   [A2] pinned sing-box release -> /usr/local/bin/sing-box
#   [A3] Reality keypair + UUID + short_id kept in /etc/sing-box/state.env (0600)
#        rendered from server.json.tpl -> /etc/sing-box/config.json (0600)
#   [A3] systemd unit sing-box.service (Restart=on-failure, enabled, active)
#   [A5] sshd hardening + fail2ban (opt-in: --hardening)
#
# Usage (on the VM, as root):
#   sudo bash setup.sh                       # converge; keeps existing keys/UUID
#   sudo bash setup.sh --rotate              # new Reality keypair + UUID + short_id
#   sudo bash setup.sh --sni www.cloudflare.com
#   sudo bash setup.sh --port 8443
#   sudo bash setup.sh --public-ip 203.0.113.10   # IP printed in credentials
#   sudo bash setup.sh --vcn --seclist-ocid <ocid>  # also open VCN security list
#   sudo bash setup.sh --hardening           # also harden sshd + install fail2ban
#   sudo bash setup.sh --creds-out /root/credentials.txt
#   sudo bash setup.sh --print-creds         # only print current credentials
# =============================================================================
set -euo pipefail

SING_BOX_VERSION="${SING_BOX_VERSION:-1.14.9}"
PORT="${PORT:-443}"
SNI="${SNI:-www.microsoft.com}"
PUBLIC_IP="${PUBLIC_IP:-}"
SECLIST_OCID="${SECLIST_OCID:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TPL="${SCRIPT_DIR}/server.json.tpl"

STATE_DIR="/etc/sing-box"
CONF="${STATE_DIR}/config.json"
STATE="${STATE_DIR}/state.env"
UNIT="/etc/systemd/system/sing-box.service"
SYSCTL_FILE="/etc/sysctl.d/99-proxy.conf"
SSHD_HARDENING="/etc/ssh/sshd_config.d/99-hardening.conf"
FAIL2BAN_JAIL="/etc/fail2ban/jail.d/sshd.local"
BIN="/usr/local/bin/sing-box"

DO_VCN=0
DO_HARDENING=0
DO_ROTATE=0
DO_PRINT_ONLY=0
CREDS_OUT=""
PORT_SET=0
SNI_SET=0

log()  { printf '\033[1;34m[setup]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[setup]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[setup] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() { awk 'NR>1 && /^#/ {sub(/^# ?/,""); print; next} NR>1 {exit}' "${BASH_SOURCE[0]}"; exit 0; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vcn)          DO_VCN=1; shift ;;
    --hardening)    DO_HARDENING=1; shift ;;
    --rotate)       DO_ROTATE=1; shift ;;
    --print-creds)  DO_PRINT_ONLY=1; shift ;;
    --port)         PORT="${2:?--port needs a value}"; PORT_SET=1; shift 2 ;;
    --sni)          SNI="${2:?--sni needs a value}"; SNI_SET=1; shift 2 ;;
    --version)      SING_BOX_VERSION="${2:?--version needs a value}"; shift 2 ;;
    --tpl)          TPL="${2:?--tpl needs a value}"; shift 2 ;;
    --creds-out)    CREDS_OUT="${2:?--creds-out needs a value}"; shift 2 ;;
    --public-ip)    PUBLIC_IP="${2:?--public-ip needs a value}"; shift 2 ;;
    --seclist-ocid) SECLIST_OCID="${2:?--seclist-ocid needs a value}"; shift 2 ;;
    -h|--help)      usage ;;
    *)              die "unknown argument: $1 (try --help)" ;;
  esac
done

# --- validation (values are substituted into sed + JSON, keep them strict) ----
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || die "invalid --port: $PORT"
[[ "$SNI" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "invalid --sni: $SNI"
[[ "$SING_BOX_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid --version: $SING_BOX_VERSION"
[[ -z "$PUBLIC_IP" || ! "$PUBLIC_IP" =~ [[:space:]] ]] || die "invalid --public-ip: $PUBLIC_IP"
[[ -f "$TPL" ]] || die "template not found: $TPL"
[[ $EUID -eq 0 ]] || die "run as root (sudo bash $0 ...)"

if ! command -v python3 >/dev/null 2>&1; then
  log "installing python3 (needed for JSON handling)"
  apt-get update -y -qq && apt-get install -y -qq python3
fi

# -----------------------------------------------------------------------------
# A1a — VCN security list (opt-in; update REPLACES the whole ingress list)
# -----------------------------------------------------------------------------
open_vcn() {
  [[ -n "$SECLIST_OCID" ]] || die "--vcn needs --seclist-ocid <ocid> (or SECLIST_OCID=... in the environment)"
  command -v oci >/dev/null 2>&1 || die "--vcn needs the OCI CLI (oci) on PATH. Open the port manually in the cloud provider firewall otherwise."
  local tmpd; tmpd="$(mktemp -d)"
  log "VCN: fetching security list $SECLIST_OCID"
  oci network security-list get --security-list-id "$SECLIST_OCID" --output json > "$tmpd/cur.json"
  if python3 - "$tmpd/cur.json" "$tmpd/new.json" "$PORT" > "$tmpd/state" <<'PY'
import json, sys
cur = json.load(open(sys.argv[1]))
out_path, port = sys.argv[2], int(sys.argv[3])
rules = cur["data"]["ingress-security-rules"]

def conv(rule):
    r = {
        "protocol": rule["protocol"],
        "source": rule["source"],
        "sourceType": rule.get("source-type", "CIDR_BLOCK"),
        "isStateless": bool(rule.get("is-stateless", False)),
    }
    if rule.get("description"):
        r["description"] = rule["description"]
    t = rule.get("tcp-options")
    if t:
        o = {}
        d = t.get("destination-port-range")
        if d:
            o["destinationPortRange"] = {"min": d["min"], "max": d["max"]}
        s = t.get("source-port-range")
        if s:
            o["sourcePortRange"] = {"min": s["min"], "max": s["max"]}
        if o:
            r["tcpOptions"] = o
    u = rule.get("udp-options")
    if u:
        o = {}
        d = u.get("destination-port-range")
        if d:
            o["destinationPortRange"] = {"min": d["min"], "max": d["max"]}
        s = u.get("source-port-range")
        if s:
            o["sourcePortRange"] = {"min": s["min"], "max": s["max"]}
        if o:
            r["udpOptions"] = o
    i = rule.get("icmp-options")
    if i:
        o = {}
        if i.get("type") is not None:
            o["type"] = i["type"]
        if i.get("code") is not None:
            o["code"] = i["code"]
        if o:
            r["icmpOptions"] = o
    return r

new_rules = [conv(x) for x in rules]
present = False
for x in new_rules:
    if x["protocol"] == "6" and x["source"] == "0.0.0.0/0" and "tcpOptions" in x:
        d = x["tcpOptions"].get("destinationPortRange", {})
        if d.get("min", 1) <= port <= d.get("max", 0):
            present = True
if not present:
    new_rules.append({
        "protocol": "6",
        "source": "0.0.0.0/0",
        "sourceType": "CIDR_BLOCK",
        "isStateless": False,
        "description": "sing-box VLESS Reality",
        "tcpOptions": {"destinationPortRange": {"min": port, "max": port}},
    })
json.dump(new_rules, open(out_path, "w"), indent=2)
print("present" if present else "changed")
PY
  then
    if [[ "$(cat "$tmpd/state")" == "present" ]]; then
      log "VCN: tcp/$PORT from 0.0.0.0/0 already allowed — no update needed"
    else
      log "VCN: appending tcp/$PORT ingress (keeping all existing rules)"
      oci network security-list update --security-list-id "$SECLIST_OCID" \
        --ingress-security-rules "file://$tmpd/new.json" --force >/dev/null
      oci network security-list get --security-list-id "$SECLIST_OCID" --output json > "$tmpd/after.json"
      python3 - "$tmpd/after.json" "$PORT" <<'PY' || die "VCN verification failed: tcp/$PORT rule not visible after update"
import json, sys
rules = json.load(open(sys.argv[1]))["data"]["ingress-security-rules"]
port = int(sys.argv[2])
for x in rules:
    t = x.get("tcp-options") or {}
    d = t.get("destination-port-range") or {}
    if x.get("protocol") == "6" and x.get("source") == "0.0.0.0/0" and d.get("min", 1) <= port <= d.get("max", 0):
        print("VCN: verified tcp/%d allowed; rules now: %d" % (port, len(rules)))
        sys.exit(0)
sys.exit(1)
PY
    fi
  else
    die "VCN: failed to compute ingress rules"
  fi
  rm -rf "$tmpd"
}

# -----------------------------------------------------------------------------
# A1b — instance iptables: ACCEPT tcp/<port> NEW above the REJECT, persisted
# -----------------------------------------------------------------------------
open_iptables() {
  local rule=(-p tcp --dport "$PORT" -m state --state NEW -j ACCEPT)
  if iptables -C INPUT "${rule[@]}" 2>/dev/null; then
    log "iptables: ACCEPT tcp/$PORT already present"
  else
    # iptables -S numbers lines like rule numbers (-P is line 1), so the line
    # number of the first REJECT/DROP is the index to insert before.
    local idx
    idx="$(iptables -S INPUT | grep -nE '^-A INPUT .* -j (REJECT|DROP)' | head -1 | cut -d: -f1 || true)"
    if [[ -n "$idx" ]]; then
      iptables -I INPUT "$idx" "${rule[@]}"
      log "iptables: inserted ACCEPT tcp/$PORT at INPUT position $idx (before REJECT)"
    else
      iptables -A INPUT "${rule[@]}"
      warn "iptables: no REJECT/DROP found in INPUT; appended ACCEPT tcp/$PORT"
    fi
  fi
  export DEBIAN_FRONTEND=noninteractive
  if ! dpkg -s iptables-persistent >/dev/null 2>&1; then
    log "iptables: installing iptables-persistent"
    echo "iptables-persistent iptables-persistent/autosave_v4 boolean true" | debconf-set-selections
    echo "iptables-persistent iptables-persistent/autosave_v6 boolean true" | debconf-set-selections
    apt-get install -y -qq iptables-persistent >/dev/null
  fi
  netfilter-persistent save >/dev/null
  grep -q -- "--dport $PORT " /etc/iptables/rules.v4 || die "iptables: tcp/$PORT missing from /etc/iptables/rules.v4 after save"
  log "iptables: persisted (tcp/$PORT present in /etc/iptables/rules.v4)"
}

# -----------------------------------------------------------------------------
# A2 — BBR + fq, persisted
# -----------------------------------------------------------------------------
sysctl_bbr() {
  local want=$'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr'
  if [[ -f "$SYSCTL_FILE" && "$(cat "$SYSCTL_FILE")" == "$want" ]]; then
    log "sysctl: $SYSCTL_FILE already up to date"
  else
    printf '%s\n' "$want" > "$SYSCTL_FILE"
    log "sysctl: wrote $SYSCTL_FILE"
  fi
  sysctl --system >/dev/null 2>&1 || true
  [[ "$(sysctl -n net.ipv4.tcp_congestion_control)" == "bbr" ]] || die "sysctl: tcp_congestion_control is not bbr"
  [[ "$(sysctl -n net.core.default_qdisc)" == "fq" ]] || die "sysctl: default_qdisc is not fq"
  log "sysctl: congestion control=$(sysctl -n net.ipv4.tcp_congestion_control) qdisc=$(sysctl -n net.core.default_qdisc)"
}

# -----------------------------------------------------------------------------
# A2 — sing-box, pinned release (x86_64 linux)
# -----------------------------------------------------------------------------
install_singbox() {
  local have=""
  [[ -x "$BIN" ]] && have="$("$BIN" version 2>/dev/null | awk '/^sing-box version/{print $3}')"
  if [[ "$have" == "$SING_BOX_VERSION" ]]; then
    log "sing-box: v$have already installed at $BIN"
    return 0
  fi
  command -v curl >/dev/null 2>&1 || { apt-get update -y -qq && apt-get install -y -qq curl ca-certificates; }
  local arch tmpd
  arch="$(uname -m)"
  case "$arch" in
    x86_64)  arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die "unsupported architecture: $arch" ;;
  esac
  tmpd="$(mktemp -d)"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-${arch}.tar.gz"
  log "sing-box: downloading $url"
  curl -fsSL -o "$tmpd/sb.tar.gz" "$url" || { rm -rf "$tmpd"; die "sing-box download failed"; }
  tar -xzf "$tmpd/sb.tar.gz" -C "$tmpd"
  install -m 0755 "$tmpd/sing-box-${SING_BOX_VERSION}-linux-${arch}/sing-box" "$BIN"
  rm -rf "$tmpd"
  log "sing-box: installed $("$BIN" version | head -1)"
}

# -----------------------------------------------------------------------------
# A3 — state (keys kept across re-runs unless --rotate)
# -----------------------------------------------------------------------------
ensure_state() {
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"

  local cli_port="$PORT" cli_sni="$SNI"
  # Deliberately global: render_config() and print_creds() consume these.
  UUID="" PRIVATE_KEY="" PUBLIC_KEY="" SHORT_ID=""

  # Saved values win over defaults; explicit CLI flags win over saved values.
  if [[ -f "$STATE" ]]; then
    # shellcheck disable=SC1090
    source "$STATE"
    [[ "$PORT_SET" == "1" ]] && PORT="$cli_port"
    [[ "$SNI_SET" == "1" ]] && SNI="$cli_sni"
  fi

  if [[ "$DO_ROTATE" == "1" || -z "$UUID" || -z "$PRIVATE_KEY" || -z "$PUBLIC_KEY" || -z "$SHORT_ID" ]]; then
    log "state: generating Reality keypair + UUID + short_id"
    local kp priv pub
    kp="$("$BIN" generate reality-keypair)"
    priv="$(printf '%s\n' "$kp" | awk '/PrivateKey:/{print $2}')"
    pub="$(printf '%s\n' "$kp" | awk '/PublicKey:/{print $2}')"
    [[ -n "$priv" && -n "$pub" ]] || die "could not parse 'sing-box generate reality-keypair' output"
    UUID="$("$BIN" generate uuid)"
    SHORT_ID="$(openssl rand -hex 4)"
    PRIVATE_KEY="$priv"; PUBLIC_KEY="$pub"
  else
    log "state: reusing existing keys from $STATE (use --rotate to regenerate)"
  fi

  [[ "$SHORT_ID" =~ ^[0-9a-f]{8}$ ]] || die "short_id is not 8 hex chars: $SHORT_ID"
  [[ "$UUID" =~ ^[0-9a-fA-F-]{36}$ ]] || die "unexpected UUID: $UUID"

  umask 077
  cat > "$STATE" <<EOF
UUID=$UUID
PRIVATE_KEY=$PRIVATE_KEY
PUBLIC_KEY=$PUBLIC_KEY
SHORT_ID=$SHORT_ID
SNI=$SNI
PORT=$PORT
EOF
  chmod 600 "$STATE"
  umask 022
}

# -----------------------------------------------------------------------------
# A3 — render config.json from server.json.tpl + write systemd unit + start
# -----------------------------------------------------------------------------
render_config() {
  local tmp; tmp="$(mktemp)"
  sed -e "s|{{UUID}}|$UUID|g" \
      -e "s|{{PRIVATE_KEY}}|$PRIVATE_KEY|g" \
      -e "s|{{SHORT_ID}}|$SHORT_ID|g" \
      -e "s|{{SNI}}|$SNI|g" \
      -e "s|{{PORT}}|$PORT|g" \
      "$TPL" > "$tmp"
  if grep -q '{{' "$tmp"; then rm -f "$tmp"; die "template still contains placeholders after render"; fi
  if [[ -f "$CONF" ]] && cmp -s "$tmp" "$CONF"; then
    rm -f "$tmp"
    log "config: unchanged ($CONF)"
    return 1   # unchanged
  fi
  install -m 600 "$tmp" "$CONF"
  rm -f "$tmp"
  log "config: rendered $CONF from $TPL (port=$PORT sni=$SNI)"
  return 0     # changed
}

write_unit() {
  local tmp; tmp="$(mktemp)"
  cat > "$tmp" <<'EOF'
[Unit]
Description=sing-box VLESS Reality server
Documentation=https://sing-box.sagernet.org
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=infinity
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  if [[ -f "$UNIT" ]] && cmp -s "$tmp" "$UNIT"; then
    rm -f "$tmp"
    log "systemd: unit unchanged"
    return 0
  fi
  install -m 644 "$tmp" "$UNIT"
  rm -f "$tmp"
  systemctl daemon-reload
  log "systemd: unit written + daemon-reload"
}

start_service() {
  local config_changed="$1"
  systemctl enable sing-box >/dev/null 2>&1
  if [[ "$config_changed" == "1" ]] || ! systemctl is-active --quiet sing-box; then
    systemctl restart sing-box
    log "systemd: sing-box (re)started"
  else
    log "systemd: sing-box already running with current config"
  fi
  sleep 2
  systemctl is-active --quiet sing-box || { journalctl -u sing-box -n 25 --no-pager >&2; die "sing-box failed to start"; }
  journalctl -u sing-box -n 6 --no-pager | sed 's/^/[journal] /'
  log "listener: $(ss -tlnp 2>/dev/null | grep -E "[:.]${PORT}[[:space:]]" | head -2 | tr -s ' ' || true)"
}

# -----------------------------------------------------------------------------
# A5 — sshd hardening + fail2ban (opt-in)
# -----------------------------------------------------------------------------
apply_hardening() {
  local tmp; tmp="$(mktemp)"
  cat > "$tmp" <<'EOF'
# Proxy Gateway Lane A hardening (see deploy/vm/hardening.md)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
EOF
  if [[ -f "$SSHD_HARDENING" ]] && cmp -s "$tmp" "$SSHD_HARDENING"; then
    log "sshd: $SSHD_HARDENING unchanged"
  else
    install -m 644 "$tmp" "$SSHD_HARDENING"
    log "sshd: wrote $SSHD_HARDENING"
    sshd -t && systemctl reload ssh
  fi
  rm -f "$tmp"
  local eff
  eff="$(sshd -T 2>/dev/null || true)"
  grep -qE '^passwordauthentication no$' <<<"$eff" || die "sshd: passwordauthentication is not 'no'"
  grep -qE '^permitrootlogin no$' <<<"$eff" || die "sshd: permitrootlogin is not 'no'"
  log "sshd: effective passwordauthentication=no permitrootlogin=no"

  export DEBIAN_FRONTEND=noninteractive
  if ! dpkg -s fail2ban >/dev/null 2>&1; then
    log "fail2ban: installing"
    apt-get install -y -qq fail2ban >/dev/null
  fi
  tmp="$(mktemp)"
  cat > "$tmp" <<'EOF'
[sshd]
enabled = true
backend = systemd
port = ssh
maxretry = 5
findtime = 10m
bantime = 1h
EOF
  if [[ -f "$FAIL2BAN_JAIL" ]] && cmp -s "$tmp" "$FAIL2BAN_JAIL"; then
    log "fail2ban: $FAIL2BAN_JAIL unchanged"
  else
    install -m 644 "$tmp" "$FAIL2BAN_JAIL"
    systemctl restart fail2ban
    log "fail2ban: wrote $FAIL2BAN_JAIL and restarted"
  fi
  rm -f "$tmp"
  systemctl enable --now fail2ban >/dev/null 2>&1
  systemctl is-active --quiet fail2ban || die "fail2ban is not active"
  log "fail2ban: active ($(fail2ban-client status sshd 2>/dev/null | grep 'Currently banned' | tr -s ' ' || true))"
}

print_creds() {
  if [[ -z "$PUBLIC_IP" ]]; then
    if command -v curl >/dev/null 2>&1; then
      PUBLIC_IP="$(curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    fi
    if [[ -z "$PUBLIC_IP" ]]; then
      PUBLIC_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    fi
    if [[ -z "$PUBLIC_IP" ]]; then
      warn "could not detect the public IP; pass --public-ip <address> or replace <YOUR_PUBLIC_IP> below"
      PUBLIC_IP="<YOUR_PUBLIC_IP>"
    fi
  fi
  local block
  block="$(cat <<EOF
# Proxy Gateway — VM VLESS+Reality credentials
# SECRET — never commit or copy into the repo.
protocol=vless
transport=tcp
flow=xtls-rprx-vision
security=reality
utls_fingerprint=chrome
ip=${PUBLIC_IP}
port=${PORT}
uuid=${UUID}
public_key=${PUBLIC_KEY}
short_id=${SHORT_ID}
sni=${SNI}
sing_box_version=${SING_BOX_VERSION}
EOF
)"
  printf '%s\n' "$block"
  if [[ -n "$CREDS_OUT" ]]; then
    umask 077
    printf '%s\n' "$block" > "$CREDS_OUT"
    chmod 600 "$CREDS_OUT"
    log "credentials written to $CREDS_OUT"
  fi
}

# =============================================================================
# main
# =============================================================================
if [[ "$DO_PRINT_ONLY" == "1" ]]; then
  [[ -f "$STATE" ]] || die "no state at $STATE — run setup first"
  # shellcheck disable=SC1090
  source "$STATE"
  print_creds
  exit 0
fi

if [[ "$DO_VCN" == "1" ]]; then open_vcn; fi
open_iptables
sysctl_bbr
install_singbox
ensure_state
CONFIG_CHANGED=0
render_config && CONFIG_CHANGED=1 || true
"$BIN" check -c "$CONF" || die "sing-box check failed for $CONF"
log "sing-box: config check OK"
write_unit
start_service "$CONFIG_CHANGED"
if [[ "$DO_HARDENING" == "1" ]]; then apply_hardening; fi
echo
log "done. credentials:"
print_creds
