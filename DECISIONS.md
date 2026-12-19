# DECISIONS.md — Proxy Gateway

**Status:** approved, Wave 0 in progress
**Date:** 2026-12-17
**Repo:** `~/projects/Proxy`
**Companion docs:** `CHECKLIST.md` (live build checklist)

---

## 1. What this is

A lightweight Windows background app that makes the sites blocked by the current router
reachable again — for browsers **and** the Steam client — by transparently sending only
those destinations through a free Oracle Cloud VM, leaving everything else on the native
network path. It learns which destinations are blocked separately for each network it joins.

## 2. Requirements

| # | Requirement | Source |
|---|---|---|
| R1 | Only restricted destinations go through the VM; working destinations stay native (no added latency, full line rate) | user |
| R2 | Coverage includes browsers **and** game clients, Steam specifically | user |
| R3 | Records are scoped **per network**; switching networks must never corrupt another network's state | user |
| R4 | Lightweight background app with a tray presence | user |
| R5 | If an outgoing request gets no response, retry via the proxy; if the proxy works, record it and forward all future requests for that host through the proxy | user |

Non-goals: anonymisation, geo-unblocking, multi-user, mobile clients, per-app split
tunnelling (may come later).

## 3. Recon facts (Campus-WiFi, 2026-12-17)

Full evidence and tables: `<design-plan>` §13. Summary:

**Network identity**

| Field | Value |
|---|---|
| SSID / BSSID | `Campus-WiFi` / `02:aa:bb:cc:dd:ae` |
| IPv4 / subnet | `10.20.0.225/22` |
| Gateway / MAC | `10.20.3.254` / `02:aa:bb:cc:dd:01` |
| DNS | `10.20.0.53`, `8.8.8.8` |
| IPv6 | link-local only |

**Blocking mechanism: TLS SNI matching with silent drop**

- Same destination IP passes or hangs purely based on the SNI in the ClientHello:
  `1.1.1.1:443` + SNI `example.com` → TLS ok in 43 ms; `1.1.1.1:443` + SNI
  `steamcommunity.com` → hangs, ~4.4 s timeout.
- Failure is a hang, never a reset. Clean handshakes measured 43–520 ms; blocked flows
  never recover. A direct TLS probe timeout separates them cleanly (2.5 s in first recon;
  raised to **8 s** in D13 after live slowness false positives).
- **DNS is clean** (system DNS matches `8.8.8.8` on every blocked host). `steamcdn-a.akamaihd.net`
  → `10.20.1.x` is a campus-local Akamai cache, legitimate and allowed.
- A TLS "handshake ok" is not proof a site works — the probe must finish the handshake
  **and read a byte**.

| Blocked | Allowed |
|---|---|
| `steamcommunity.com` | `steampowered.com` apex (301) |
| `store.steampowered.com` | `epicgames.com` apex (301 → store) |
| `help.steampowered.com` | `epicgames.dev` (301) |
| `checkout.steampowered.com` | `cdn.akamai.steamstatic.com` (local cache) |
| `api.steampowered.com` | `steamcdn-a.akamaihd.net` (local cache) |
| `store.epicgames.com` | `example.com`, `github.com`, `google.com`, `cloudflare.com`, `wikipedia.org`, `pypi.org` |
| `launcher.epicgames.com` | |
| `tracking.epicgames.com` | |

**Oracle VM (existing, use as-is)**

| Field | Value |
|---|---|
| Name / state | `Tunnel` / RUNNING |
| Shape | `VM.Standard.E2.1.Micro` (1/8 OCPU, 956 MB RAM, 49 GB disk, ~0.48 Gbps cap) |
| Region / AD | `me-example-1` / `EXAMPLE:ME-EXAMPLE-1-AD-1` |
| Public / private IP | `203.0.113.10` / `10.0.0.10` |
| OCID | `<INSTANCE_OCID>` |
| Subnet / VCN | `Proxy-Subnet` `10.0.0.0/24` / `Proxy-VCN` |
| OS | Ubuntu 22.04.5 LTS, kernel 6.8.0-1062-oracle, **x86_64** |
| SSH | `ubuntu@203.0.113.10`, passwordless sudo, key `~/.ssh/id_ed25519` |
| Reachability from Campus-WiFi | TCP 22 open, **48 ms**; 443 + 80 timeout (VM firewall, not gateway) |
| VCN ingress | TCP 22, ICMP only — `Default Security List for Proxy-VCN` (`<SECLIST_OCID>`) |
| iptables INPUT | ACCEPT 22, then `REJECT --reject-with icmp-host-prohibited` |
| Installed | nothing (no sing-box/xray/nginx) |
| OCI CLI | `~/bin/oci.exe`, profile `DEFAULT`, region `me-example-1` |

---

## 4. Architecture

```
  Chrome / Steam / any app
          |  all TCP + UDP captured (Wintun TUN, 172.19.0.1/30, MTU 1420)
          v
   +-------------------------------------------------------------+
   |  sing-box (client)                                          |
   |  rules, in order:                                           |
   |   1. inbound == agent-proxy (127.0.0.1:1081)       -> vm     |
   |   2. process_name in {proxy-agent.exe, python.exe} -> direct |
   |   3. rule_set "blocked" (rules/<net>.json)         -> vm     |
   |   4. ip_is_private (v4 + v6)                       -> direct |
   |   5. protocol == dns                               -> direct |
   |   6. final                                         -> direct |
   +-----------------------------+-------------------------------+
                                 | VLESS + Reality, TCP 443
                                 v
                    +---------------------+       +───────────────────────+
                    | Oracle VM (Tunnel)  |       | Python agent          |
                    | sing-box server     |       | netid   store         |
                    | Ubuntu 22.04 x86_64 |       | prober  ruleset       |
                    | BBR, 443 open       |       | observer supervisor   |
                    +---------------------+       | engine (tray API)     |
                                                  +───────────+───────────+
                                                              |
                                               Clash API 127.0.0.1:9090
                                               (GET /connections, POST /configs)
```

Hot path: TUN → sing-box → `direct` (native speed). The Python agent is **not** in the
path of routed traffic. It observes, learns, and reloads rules.

---

## 5. Decisions (ADR)

### D1 — Data plane is `sing-box`, Python is the brain
**Decision:** Use `sing-box` (+ `wintun.dll`) for TUN capture, sniffing, Reality, and
routing. Python decides *what* to route and drives sing-box via config + Clash API.
**Reasoning:** TUN, TLS/HTTP Host sniffing, UDP NAT, and Reality are months of work in
Python and would cap throughput at ~100–300 Mbps. sing-box is a single static binary,
MIT-licensed, config-driven, with a local HTTP API for observation and reload.
**Rejected:** WireGuard full-tunnel (proxies everything → breaks R1); Proxifier/WinDivert
(closed source, AV-flagged); PAC-only (cannot cover Steam → breaks R2); custom Python TUN
(throughput, timeline).

### D2 — Default route is `direct`; the proxy is an allowlist
**Decision:** `route.final = "direct"`. Only hosts in the per-network learned rule set use
the `vm` outbound.
**Reasoning:** R1. Native path for ~99% of traffic = zero added latency, full line rate.
**Consequence:** An unknown blocked host fails once before being learned. Accepted;
browsers and Steam retry automatically and the fix lands in ~3 s.

### D3 — TUN capture, decide by domain name
**Decision:** `tun` inbound with `auto_route`, `strict_route`, `sniff: true`, MTU 1420.
**Reasoning:** R2. Steam's store/community traffic and its CDN use hostnames that must be
matched; Steam does not reliably honour the Windows system proxy. TUN + TLS SNI / HTTP Host
sniffing is the only mechanism that names that traffic cleanly.
**Consequence:** Needs admin + a virtual adapter driver. Anti-cheat titles may object to a
virtual adapter — documented limitation.

### D4 ? The agent's own traffic bypasses the tunnel
**Decision:** First route rule: `inbound: ["agent-proxy"] -> vm`; second route rule:
`process_name: ["proxy-agent.exe", "python.exe"] -> direct`.
The agent measures the real direct path with its own sockets; its proxy-side probes dial a
`mixed` inbound on `127.0.0.1:1081` whose rule is forced `-> vm`.
**Reasoning:** Otherwise the prober measures the tunnel against itself and always concludes
"blocked". Loopback is not captured by TUN, so talking to 1081 is not double-routed.
**Verified correction (2026-12-18, live Campus-WiFi):** the `agent-proxy` inbound rule MUST be
first. sing-box applies route rules to `inbound/mixed` flows too and the mixed flow is owned
by the agent process (python.exe / proxy-agent.exe); with `process_name` first the agent's
proxy probe went `direct` (sing-box log: `inbound/mixed[agent-proxy] -> outbound/direct`).
With `agent-proxy` first the log shows `inbound/mixed[agent-proxy] -> outbound/vless[vm]`.

### D5 — Tunnel protocol: VLESS + Reality on TCP 443 — FINAL
**Decision:** VLESS + Reality, `utls` fingerprint `chrome`, handshake SNI borrowed from a
site verified `CLEAN` on this network, port 443.
**Reasoning:** Recon proved SNI-based active filtering (see §3), so any plaintext-SNI tunnel
or any proxy endpoint whose name is on the list is dead on arrival. Reality carries a real
TLS 1.3 handshake to a real site's name: to the gateway it is an ordinary HTTPS session.
No domain or certificate needed. Shadowsocks-2022 would also defeat SNI matching but looks
like opaque random bytes on 443 — weaker on an actively inspecting network.
**Rejected:** plain CONNECT proxy (works, but leaks its own name and has no stealth);
Hysteria2 (UDP/QUIC widely throttled; keep as fallback).

### D6 ? Learning loop reads sing-box's connection table
**Decision:** Poll `GET /connections` every 1 s with the Clash API secret. Failure signals:
a connection that hung for >2 s after downloading at most `suspect_max_download` bytes
(default 32 KiB — a completed TLS handshake is only certificates), or a connection that
ended in <1 s with 0 bytes, or a still-listed connection with no download growth for >2 s
(and younger than `stall_window_s` 60 s). Queue its `metadata.host` as a suspect, probe
direct vs `agent-proxy`, and if direct fails while proxy succeeds: persist record → rewrite
rule set → reload (D8: restart on 1.14.9).
**Reasoning:** This is R5 implemented against the engine's own accounting. Debounce 60 s
per host. Never learn loopback, private IPs, or the VM's own address.
**Verified correction (2026-12-18, live Campus-WiFi):** (1) the router lets the TLS handshake
complete and drops the first application read, so `/connections` shows ~5.6 KiB downloaded
on blocked flows — a strict `download == 0` rule never learned anything; (2) after the
client gives up, sing-box keeps the dead flow listed for minutes, so waiting for the
connection to disappear is not enough — a no-growth live stall is checked too. Normal short
transfers that delivered payload and old idle keep-alive flows are not probed.
**Rejected:** per-connection retry in the engine (sing-box has no "try direct then fall back"
outbound); Python in the hot path for all traffic (throughput, breaks R1's spirit).

### D7 — Network identity is link-layer, never IP alone; BSSID is metadata only
**Decision:**
- Wi-Fi: `key = sha1(f"wifi|{ssid}|{gateway_mac}|{subnet}")[:12]`
- Ethernet: `key = sha1(f"ethernet|{gateway_mac}|{subnet}")[:12]`
- `subnet` normalised CIDR (e.g. `10.20.0.0/22`); sources: SSID from `netsh wlan show
  interfaces`, gateway MAC from `GetIpNetTable2`/`arp`, subnet from the adapter.
- BSSID is stored on `NetworkId` as metadata but **excluded from the key**. Debounce 2
  identical samples before reporting a change.
**Reasoning:** R3. DHCP re-leases and AP roaming must not fork a profile; a different
network that reuses `192.168.1.0/24` must not merge into an existing one. Unknown networks
auto-create a blank profile — never inherit another network's rules.
**Recon correction (2026-12-17):** live `netsh` showed the same SSID `Campus-WiFi` on two APs
with BSSIDs `02:aa:bb:cc:dd:ae` and `02:aa:bb:cc:dd:eb`, same gateway MAC
`02:aa:bb:cc:dd:01`. Including BSSID in the key (as first drafted) would have forked the
profile on every roam. BSSID was removed from the key.

### D8 — Rule set is a local file, rewritten and hot-reloaded
**Decision:** `rules/<key>.json` in sing-box `source` rule-set format, referenced as a
`type: local` rule_set; reload via Clash API (`POST /configs?force=true`), never a process
restart.
**Reasoning:** One small file + ~150 ms reload keeps every existing connection alive.
Process restart would drop all sockets on each learned domain.

**Verified deviation (2026-12-17, Lane B):** on pinned sing-box **1.14.9**, `PUT /configs?force=true`
(and `ruleprovider` update) are no-op stubs in `experimental/clashapi` — returns 204 but routes
stay on the old rule set (tested with the real binary + source check at tag v1.14.9). The rule
set is still a local file rewritten per network; `SingBoxSupervisor.reload()` therefore defaults
to `reload_mode="restart"`: re-render runtime config + restart sing-box in place (brief drop for
existing flows, typically <1 s; everything else remains direct). `reload_mode="api"` keeps the
documented request shape for a future sing-box upgrade. Also: legacy inbound `sniff` fields are
removed in 1.13+; replaced by `route.rules[0] = {"action": "sniff"}` (override off).

### D9 — DNS: direct by default, poisoning canary kept
**Decision:** Direct DNS is the default resolver. Hosts known-blocked resolve via DoH
through the tunnel. On each network change a canary compares router DNS with
DoH-through-VM and flags `dns-poisoned` when they disagree.
**Reasoning:** Confirmed on Campus-WiFi: DNS is **not** poisoned, so the fast local resolver
stays for everyone and there is no DNS latency tax. The canary is cheap insurance for
other networks.

### D10 — Stack: Python 3.12 + pystray/tkinter, PyInstaller onefile, Task Scheduler autostart
**Decision:** Python for the agent, `pystray` + `tkinter` UI, PyInstaller `--onefile
--noconsole`, autostart via Task Scheduler "highest privileges".
**Reasoning:** Installed; fastest to iterate; asyncio is plenty for probing and observation.
Autostart must be a scheduled task because TUN needs elevation and a per-login UAC prompt is
unacceptable.
**Rejected:** C# (better fit, slower to build), Go (not installed), Node (weak at low-level
networking).

**Packaging (Wave 3, verified live 2026-12-17):** entry point `main.py`; PyInstaller onefile
`--noconsole` via `deploy/windows/proxy-agent.spec` + `deploy/windows/build.py` writes
`dist/proxy-agent.exe` (56.8 MB), bundling `client/config.base.json`, `singbox/sing-box.exe` and
`singbox/wintun.dll`. When frozen, `AppPaths.singbox_binary` resolves
`<sys._MEIPASS>/singbox/sing-box.exe` and `AppPaths.base_config` `<sys._MEIPASS>/client/config.base.json`,
falling back to the exe directory if not bundled. Single instance is a `Local\ProxyGatewayAgent`
named mutex (`CreateMutexW`, `ERROR_ALREADY_EXISTS` → exit 0).

### D11 — Git from step zero, orchestrator-owned shared files
**Decision:** `git init` before any lane writes code. `core/contracts.py`,
`pyproject.toml`, `requirements.txt`, `README.md`, `.gitignore` are orchestrator-only.
Each lane owns its directories; the orchestrator commits per lane.
**Reasoning:** Parallel agents on one working tree need a diff history and strict
ownership boundaries.

### D12 — Use the existing `Tunnel` VM; open 443 in two layers
**Decision:** Use `Tunnel` (`203.0.113.10`, E2.1.Micro, me-example-1) as-is. No new
provisioning (the A1 monitor job never got capacity). Open TCP 443 in **both** the VCN
security list (add ingress rule to `Default Security List for Proxy-VCN`) and the instance
iptables (insert `ACCEPT` above the `REJECT`), persist the latter.
**Reasoning:** Already free and running; 48 ms from the restricted network; 956 MB RAM is
plenty for sing-box; 0.48 Gbps cap is fine because Steam's CDN stays direct (verified
allowed) — only store/community/api hosts traverse the tunnel.
**Access:** private key stays at `~/.ssh/id_ed25519`; **never
copied into the repo**. A `~/.ssh/config` host alias `tunnel-vm` points at it.

### D13 — Probe timeout and success definition
**Decision:** Direct TLS probe timeout **8 s** (originally 2.5 s); `ok` requires a completed
TLS handshake **and** at least one byte read. Blocked flows hang forever; clean handshakes
finish in 0.1–1.5 s.
**Reasoning:** Recon numbers. TCP connect success alone is meaningless: the gateway lets
TCP connect through and only stalls after reading the ClientHello.
**Verified correction (2026-12-18, live Campus-WiFi):** at 2.5 s, reachable hosts
(`accounts.google.com`, `www.numerade.com`) were occasionally slower than the timeout under
WiFi load and got falsely learned as `sni-drop` (direct curl later 2.1–5.6 s). 8 s gives
margin; blocked flows still time out cleanly. `CLOSE_TIMEOUT_S` 0.5 s bounds socket close
(`wait_closed` hung ~30 s on a blackholed TLS peer).

### D14 — Blocking classification vocabulary
**Decision:** `Method = clean | ip-blackhole | dns-poisoned | sni-reset | sni-drop | unknown | manual`
(`manual` added 2026-12-17 for tray "Force-proxy domain" overrides, confidence 1.0).
On Campus-WiFi the expected method is `sni-drop`. `ip-blackhole` and `dns-poisoned` stay in
the schema for other networks.
**Reasoning:** Keep the schema general; the prober's output on this network must be
literally the observed failure (`timeout` during handshake/read → `sni-drop`).

### D15 — Elevation: `requireAdministrator` UAC manifest in the build
**Decision:** The PyInstaller build embeds a Windows manifest with
`requestedExecutionLevel level="requireAdministrator"` (`deploy/windows/proxy-agent.manifest`,
wired through `EXE(..., manifest=..., uac_admin=True)` in `proxy-agent.spec` — PyInstaller
rewrites the level attribute from `uac_admin`, so the flag is required too).
**Reasoning:** sing-box TUN needs administrator rights; launching the exe unelevated fails with
`FATAL configure tun interface: Access is denied` and the engine reports `error`. With the
manifest, a manual launch prompts for elevation (UAC) and the logon Task Scheduler task starts
it elevated silently. `install_task.ps1` / scheduled task remain the no-prompt autostart path.

### D16 — Target server editable from the tray (no hand-edited files)
**Decision:** The tray menu has **Change server…** (`TrayController.on_change_server`,
`ui/dialogs.ask_server_settings`). The dialog collects address, port, UUID, Reality public key,
short ID, SNI, flow and uTLS fingerprint; blank UUID / public key / short ID fields keep the
stored values. Input is validated exactly like `credentials.txt`
(`core.config.validate_server_settings`, `allow_blank_secrets=True` for the dialog pass), then
`core.server.ServerSettingsManager` merges it over the existing DPAPI-protected `secrets.json`,
preserves `clash_secret` and re-encrypts at rest. `SingBoxSupervisor.update_target()` swaps
`vm_host` / `vm_port` / config writer / Clash secret, and `EngineImpl.update_server_settings()`
re-renders the runtime config and reloads (restart-in-place) the tunnel. Secret fields are never
prefilled in the dialog, logged, or returned by summaries.
**Deployment:** `deploy/vm/setup.sh` accepts `--public-ip` and `--seclist-ocid` (generic bundle:
`--seclist-ocid` required for `--vcn`, no personal IP/OCID defaults). `deploy/release.py` zips
`DEPLOY.md` (as `README.md`), `setup.sh`, `server.json.tpl`, `hardening.md` and `VERSION.txt`
into `dist/proxy-gateway-server-<version>.zip`; `credentials*` / `*.env` are never included.

---

## 6. Frozen interfaces

`core/contracts.py` is owned by the orchestrator only. Lanes depend on these Protocols,
never on each other's concrete classes:

- `NetworkDetector.current() -> NetworkId | None`
- `Store`: `load`, `save`, `record`, `forget`, `blocked_hosts`, `whitelist`,
  `add_whitelist`, `remove_whitelist`, `list_networks`
- `Prober`: `async probe(host)`, `async probe_many(hosts)`, `async sweep_stale(key, older_than_s)`
- `RuleSetWriter.write(key, blocked) -> Path`
- `SingBoxController`: `start(key)`, `stop()`, `reload()`, `health()`, `connections()`
- `Engine` (UI facade): `state`, `pause()`, `resume()`, `force_proxy(host)`,
  `never_proxy(host)`, `reload_rules()`, `restart_tunnel()`, `current_network()`,
  `blocked_count()`
- Data types: `NetworkId`, `DomainRecord`, `NetworkProfile`, `ProbeResult`, `ConnSnapshot`,
  `Health`

Any lane may **add** helpers; changing a signature requires orchestrator approval (stop and
escalate). Every lane tests against in-memory fakes; no test touches the real network.

## 7. Data and storage

Everything lives under `%LOCALAPPDATA%\ProxyGateway\`:

| Path | Content |
|---|---|
| `networks/<key>.json` | Per-network profile: `schema`, `network` (NetworkId fields), `label`, `first_seen`, `last_seen`, `whitelist`, `ip_blackhole`, `domains{host: DomainRecord}` |
| `networks/corrupt/<key>-<ts>.json` | Quarantined unparseable profiles (never silently deleted) |
| `rules/<key>.json` | Generated sing-box source rule set: `{"version":1,"rules":[{"domain_suffix":[...]}]}` |
| `config.json` | User prefs: ports, `fail_closed` (default false = fail open), log level |
| `secrets.json` | VM IP, port, UUID, Reality public key, short_id, SNI — DPAPI-protected (per-user) |
| `state.json` | Last network key, paused flag, clean-shutdown marker |
| `logs/` | Rotating 5 × 2 MB per component |

Writes are atomic (temp + `os.replace`). Profile writes are per-key; no lane ever rewrites
another network's file.

## 8. Orchestration

### Lanes and ownership

| Lane | Scope | Owns | Depends on |
|---|---|---|---|
| **O** — Orchestrator | scaffolding, contracts, reviews, commits, gate decisions | root files, `core/contracts.py`, `tests/fakes.py` | — |
| **0 — Recon tool** | reusable `tools/diagnose.py` | `tools/` | contracts |
| **A — Infra** | VM: VCN + iptables 443, sing-box server, Reality keys, systemd, BBR, hardening, **credentials** | `deploy/vm/` | — |
| **B — Data plane** | config templating, sing-box supervisor, `Engine` facade, secrets | `core/config.py`, `core/supervisor.py`, `core/engine.py`, `client/` | A (creds) |
| **C — Brain core** | netid, store, prober, ruleset | `core/netid.py`, `store.py`, `prober.py`, `ruleset.py` | contracts |
| **D — Learning loop** | observer, suspect detection, auto-fix | `core/observer.py` | C |
| **E — UI & packaging** | tray, dialogs, autostart, install task, PyInstaller | `ui/`, `deploy/windows/` | B (`Engine`) |
| **F — QA** | integration tests, validation matrix | `tests/integration/` | all |

### Waves and gates

```
Wave 0  O: git init, scaffolding, contracts.py, fakes, DECISIONS/CHECKLIST   ← current
Wave 1  parallel: [A: VM] [C: brain core] [0: diagnose.py]
        G2 = from Campus-WiFi: 443 open + a stock sing-box client via credentials.txt
             loads https://ifconfig.me = 203.0.113.10, and store.epicgames.com works
Wave 2  parallel: [D: observer] [B: data plane + engine] [E-shell: tray]
        G4 = one blocked domain learned end-to-end on Campus-WiFi in < 5 s
Wave 3  [E-final] → [F: QA validation matrix]
        G6 = validation matrix green on Campus-WiFi + one other network
```

### Handoff report (mandatory for every lane)

```
LANE: <letter>
STATUS: done | blocked | partial
FILES: <paths created/modified>
TESTS: <command> -> <n passed / n failed>
CONTRACTS: unchanged | requested change (see BLOCKER)
DEVIATIONS: <built differently than planned, and why>
BLOCKER: <what you need from the orchestrator>
NEXT: <what the next lane can rely on>
```

Rules: one lane per directory; no lane edits orchestrator files; no new third-party
dependency without approval; no lane commits; no lane touches the real network in tests;
no lane copies secrets or SSH keys into the repo.

## 9. Risks

| Risk | Mitigation |
|---|---|
| Gateway blacklists the Reality SNI too | Pick SNI from hosts verified `CLEAN` in §3 (`www.microsoft.com`, `www.cloudflare.com`, `www.google.com`); keep alternates; re-test at G2 |
| Gateway blocks the VM IP on 443 specifically (22 works, 443 untested) | G2 step 1 tests it; fallback port 8443 recorded in the change log |
| UDP/QUIC already looks filtered (`ERR_QUIC_PROTOCOL_ERROR` on a control) | TCP 443 only; no QUIC dependency |
| Anti-cheat objects to the virtual adapter | Documented limitation; per-app fallback is future work |
| E2.1.Micro is much slower than its 0.48 Gbps cap in practice | Tunnel-bound pages/API are ~7–9 Mbps (measured), not 0.48 Gbps | Fine for blocked store/community pages and API calls; Steam CDN/static hosts stay direct. Do not plan game downloads through the tunnel. Upgrade shape only if this hurts |
| Oracle double firewall (VCN + iptables) | Both confirmed closed today; Phase 1 opens both and G2 verifies from the restricted network |
| MTU 1500 blackholes large packets over Reality | MTU 1420 from the start; `ping -f -l 1372` check on the VM |
| Chrome Secure DNS bypasses DNS rules | DNS is not poisoned here; canary kept for other networks |
| Agent learns its own loop into the rule set | observer refuses loopback / VM IP / private ranges; `agent-proxy` inbound rule is first (agent proxy traffic -> vm), `process_name` rule second (agent direct probes stay native) |
| Parallel lanes touch shared files | Ownership rules above; orchestrator commits per lane |

## 10. Defaults for the remaining open questions

1. VM down → **fail open** (direct attempt, fails naturally). Toggle for fail-closed later.
2. Unknown network → **start, learn, proxy only what probes confirm**.
3. Records → **per-machine, with an export button**.

## 11. Change log

| Date | Change |
|---|---|
| 2026-12-15 | Initial plan (`<design-plan>`) |
| 2026-12-17 | Recon completed; D5, D9, D12, D13, D14 finalized; file adopted as `DECISIONS.md` |
| 2026-12-17 | Wave 0: repo scaffolded, contracts frozen |
| 2026-12-17 | D7 corrected: BSSID excluded from network key (roaming observed between `…:ae` and `…:eb` APs, same SSID + gateway MAC) |
| 2026-12-17 | Lane 0 landed: `tools/diagnose.py` reproduces recon (3 CLEAN, 5 SNI_BLOCKED) |
| 2026-12-17 | Lane C landed: netid/store/prober/ruleset, 185 tests green; live key `dd115d21b63d`; BSSID `…:eb` observed |
| 2026-12-17 | Host quirk: default `tmp_path` fails (locked `%TEMP%\\pytest-of-<user>`); run pytest with `PYTEST_DEBUG_TEMPROOT` pointed at a writable dir |
| 2026-12-17 | Lane A landed: VCN + iptables 443 open, sing-box 1.14.9 + Reality + BBR on the VM, hardened, reboot-safe; **gate G2 passed** from Campus-WiFi (`ifconfig.me` → `203.0.113.10`, Steam hosts 200). `store.epicgames.com` returns a Cloudflare 403 challenge to curl/headless (real browser expected to pass) |
| 2026-12-17 | Measured tunnel bulk throughput on E2.1.Micro: **~7–9 Mbps** (CPU-bound on 1/8 OCPU), not the theoretical 0.48 Gbps. Fine for blocked pages/API; large downloads must stay on direct CDN paths (Steam CDN is allowed) |
| 2026-12-17 | G2 re-verified independently from **home network `Home-WiFi`** (`192.168.50.70/24`, gw `192.168.50.1`): tunnel `ifconfig.me` = `203.0.113.10`; `steamcommunity.com` 200 (0.72 s), `store.steampowered.com` 200 (1.13 s), `launcher.epicgames.com` 200 (0.95 s) via tunnel; direct works there too (home isn't filtered) → second network available for R3 isolation checks |
| 2026-12-17 | Lane D landed (`core/observer.py`): learning loop with 60 s per-host debounce, LRU candidates (5000), excluded-host filters, `reset()`, `sweep()`; orchestrator review fix: empty `/connections` snapshot is not a reset (lone blocked flow still learned) — explicit `reset()` only |
| 2026-12-17 | Lane E-shell landed: `TrayController`/`TrayApp` (pystray+Pillow, generated state icons), tkinter dialogs, PowerShell `Register-ScheduledTask` autostart helpers + `deploy/windows/install_task.ps1`, 101 UI tests |
| 2026-12-17 | Lane B landed: `client/config.base.json` (sniff action migrated from removed inbound `sniff` fields), `core/config.py` (AppPaths, DPAPI secrets, prefs, runtime config, logging, credential import CLI), `core/supervisor.py` (process supervision/backoff/pid-file/orphan reap, Clash API health + `/connections`), `core/engine.py` (EngineImpl state machine + observer integration), 89 tests + `sing-box check` on rendered config. **D8 deviation verified**: sing-box 1.14.9 Clash API reload is a no-op stub → reload = re-render + in-place restart. Orchestrator review fix: added `manual` to the method vocabulary (`contracts`/`store`) and `EngineImpl.force_proxy` records `method="manual"`. Real DPAPI `secrets.json` seeded; `client/singbox/sing-box.exe` 1.14.9 placed (gitignored); `wintun.dll` still to add |
| 2026-12-17 | `wintun.dll` 0.14.1 amd64 placed next to `sing-box.exe` (gitignored, SHA-256 `e5da8447…dafce`); PyInstaller 6.22.3 installed |
| 2026-12-17 | Wave 3 landed: `main.py` (single-instance mutex `Local\ProxyGatewayAgent`, `build_engine` wiring, logging, missing-secrets dialog/exit 2, `TrayApp.run` + `shutdown`, hidden `--smoke-seconds`), frozen bundle paths (`<sys._MEIPASS>/singbox/sing-box.exe`, `<sys._MEIPASS>/client/config.base.json`), `deploy/windows/proxy-agent.spec` + `build.py` (onefile noconsole with sing-box + wintun + generated icon), `tools/live_check.py`, `tests/test_main.py`; built `dist/proxy-agent.exe` (56.8 MB) and elevated smoke run verified tray/engine/TUN/clean shutdown |
| 2026-12-17 | Live elevated home-network TUN check (`tools/live_check.py`) passed: `84448d3ff901` (`Home-WiFi`), `ProxyGW` TUN present, direct TUN egress home IP (not VM), agent proxy + `force_proxy` via VM `203.0.113.10`, `never_proxy` direct, observer learns nothing on unfiltered network, clean shutdown with no sing-box left and adapter removed. Found and fixed two netid bugs: stale ARP → gateway MAC null (now ping-primes ARP + caches MAC, `73e3444`); own `ProxyGW` TUN default route became a fake network (now excluded in PowerShell/ipconfig/raw and SSID only attached to wireless uplinks, `bbf3ce5`). `G4` still open (needs filtered Campus-WiFi) |
| 2026-12-18 | Gate G4 passed on Campus-WiFi (elevated `tools/g4_check.py`): fresh `dd115d21b63d` profile -> direct `steamcommunity.com` hangs -> observer learns `method: sni-drop` -> rule set rewritten -> retry `chains: ["vm"]`, control `example.com` `chains: ["direct"]`; home profile `84448d3ff901` byte-identical. Fixed live: observer hung-flow/TLS-handshake suspect detection (32 KiB + live stall window, reload clears tracked flows), `_close_writer` 0.5 s bound + abort (`wait_closed` hung ~30 s), `agent-proxy` inbound rule moved before `process_name` (agent proxy had gone direct), direct probe timeout 2.5 s -> 8 s (slow reachable hosts false-positived; two records removed). 3 new observer tests + prober close tests + config order test; full suite green |
| 2026-12-18 | Lane F live QA on Campus-WiFi (`tests/integration/qa_live.py`, elevated): rows 1, 2/3, 8, 10, 12 green. Fresh `store.steampowered.com` first direct failure (rc 56) -> learned `sni-drop` (`direct_fail:1`, `proxy_ok:1`) -> retry 200 `chains:["vm"]`; Steam CDN header images 200 `chains:["direct"]`; temporary firewall block of `203.0.113.10` -> state `vm-down`, tray `#d33a2c`, `example.com` still direct, unblock -> `active` + blocked host 200; corrupt profile quarantine verified live + engine startup integration test. `tools/diagnose.py` default timeout fixed 2.5 s -> 8 s (at 2.5 s concurrent seed probes misclassified slow `CLEAN` controls); default run now reproduces recon: 3 CLEAN + 5 SNI_BLOCKED. `dist\proxy-agent.exe` rebuilt with latest config/code. Still open: manual rows 4 (Steam client login/download, real browser Epic), 5/6/7 (second network/hotspot), 9 (autostart task install + cold reboot), 11 (30 min idle soak) |
| 2026-12-18 | Fixed autostart task registration: `New-ScheduledTaskAction` rejects an empty `-Argument` (`ValidateNotNullOrEmpty`), which made `deploy/windows/install_task.ps1` fail with `ParameterArgumentValidationError`; `ui/autostart.build_task_script` and the deploy script now omit `-Argument` when no arguments are passed. Tests updated (`test_build_task_script_empty_args_and_default_user`, `test_install_task_ps1_contents`) |
| 2026-12-19 | Lane F elevated reruns: task `ProxyGateway` registered (`registered=True state=Ready`), smoke exe exit 0 with no strays; live QA 32/33 (only `row8_blocked_works_after_recovery` failed once); user cold reboot confirmed tray auto-started via scheduled task with no UAC prompt (row 9); user confirmed Steam and Epic open through the tunnel when elevated (row 4 manual; Epic slow is expected on the E2.1.Micro). Idle soak 30 min: max working set 130.48 MB, avg CPU 2.73% one core (within budgets); harness timer/count race fixed afterward but not rerun live |
| 2026-12-19 | Added D15 admin manifest (`deploy/windows/proxy-agent.manifest` + spec `manifest=`); added D16 tray **Change server…** (`core/server.py`, `ui/dialogs.py`, `ui/tray.py`, `core/supervisor.update_target`, `EngineImpl.update_server_settings`, `main.build_engine` wiring); generic server deploy flags (`--public-ip`, `--seclist-ocid`) and `deploy/vm/DEPLOY.md`; `deploy/release.py` server bundle packager + tests; offline test suite green |
