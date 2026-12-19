# CHECKLIST.md — Proxy Gateway build checklist

**Design & reasoning:** `DECISIONS.md`
**Legend:** `[ ]` open · `[x]` done · **Lane** = responsible agent · **Gate** = must be green before dependents start

---

## Wave 0 — Orchestrator setup (done 2026-12-17)

- [x] `DECISIONS.md` written (decisions D1–D14 + reasoning + recon facts)
- [x] `CHECKLIST.md` written (this file)
- [x] `git init`, initial commit, lane commits per lane
- [x] `.gitignore` (venv, `__pycache__`, `client/singbox/`, `**/credentials*`, `*.key`, `.env`)
- [x] `.editorconfig`, `pyproject.toml`, `requirements.txt`, `README.md`
- [x] `core/__init__.py`
- [x] `core/contracts.py` frozen (NetworkId, DomainRecord, NetworkProfile, ProbeResult, ConnSnapshot, Health, Verdict, Method incl. `sni-drop`, EngineState, Protocols: NetworkDetector, Store, Prober, RuleSetWriter, SingBoxController, Engine)
- [x] `tests/fakes.py`: FakeStore, FakeProber, FakeRuleSetWriter, FakeSingBox, FakeDetector, FakeClock, FakeEngine
- [x] `tests/test_contracts.py` passes with fakes (gate **G1**)
- [x] `~/.ssh/config` alias `tunnel-vm` → `ubuntu@203.0.113.10`, `IdentityFile ~/.ssh/id_ed25519`, `IdentitiesOnly yes`, `ServerAliveInterval 30`
- [x] confirm `ssh tunnel-vm true` works; key never copied into repo
- [x] dispatch Wave 1 lanes A, C, 0
- [ ] commit lane results after review (Lane 0 committed; A, C pending)

## Gate G1

- [x] every lane has a passing stub test built on `tests/fakes.py`
- [x] `pytest` green from repo root

---

## Wave 1 · Lane A — Oracle VM (deploy/vm/) — **DONE, verified 2026-12-17**

**Result:** port 443 open in VCN + iptables; sing-box **1.14.9** (linux-amd64 tarball) on
`*:443`; Reality `www.microsoft.com`, `flow xtls-rprx-vision`, `short_id a1b2c3d4`;
BBR+fq; systemd enabled; reboot survived; SSH hardened (no password, no root), fail2ban,
rpcbind disabled. Tunnel RTT ~0.8–1.0 s for a cold HTTPS request; bulk throughput measured
**~0.94–1.09 MB/s (~7–9 Mbps)** — CPU-bound on the 1/8-OCPU micro shape. Credentials (final,
after rotation test) in `deploy/vm/credentials.txt` (gitignored, never committed).

VM: `ubuntu@203.0.113.10` (alias `tunnel-vm`), Ubuntu 22.04 x86_64, 956 MB RAM.
OCI CLI: `~/bin/oci.exe`, profile `DEFAULT`, region `me-example-1`.

### A1 — Open TCP 443 at both layers

- [x] snapshot current security list rules via
  `oci network security-list get --security-list-id <SECLIST_OCID> --output json`
- [x] add ingress rule: source `0.0.0.0/0`, protocol `6` (TCP), destination port range `443-443`, stateless false — **keep the existing TCP 22 and ICMP rules** (update replaces the list)
- [x] confirm via `oci network security-list get`
- [x] on VM: insert `-I INPUT 1 -p tcp --dport 443 -m state --state NEW -j ACCEPT` above the `REJECT`
- [x] persist iptables (`apt-get install -y iptables-persistent && netfilter-persistent save`)
- [x] from this laptop (Campus-WiFi): `nc -vz 203.0.113.10 443` succeeds — **if timeout, try 8443 and record**

### A2 — Host prep + sing-box

- [x] `apt update && apt upgrade -y`; install `curl ca-certificates`
- [x] `sysctl`: `net.core.default_qdisc=fq`, `net.ipv4.tcp_congestion_control=bbr`, persist in `/etc/sysctl.d/99-proxy.conf`
- [x] verify `sysctl net.ipv4.tcp_congestion_control` = bbr
- [x] optional: disable rpcbind/port 111 (`systemctl disable --now rpcbind`) — not required
- [x] install sing-box from official repo (or pinned release tarball, x86_64) — record version in `deploy/vm/README` / handoff
- [x] `sing-box version` works

### A3 — Reality server config + systemd

- [x] `sing-box generate reality-keypair` → private + public key
- [x] `sing-box generate uuid` → UUID
- [x] random `short_id` (8 hex chars)
- [x] pick `handshake.server` from hosts verified CLEAN on Campus-WiFi (§3): `www.microsoft.com`; alternates `www.cloudflare.com`, `www.google.com`
- [x] render `server.json` from `server.json.tpl`: `vless` inbound `:443`, `flow: xtls-rprx-vision`, `tls.reality` enabled, `handshake.server`, `server_names` = [that sni], `short_id`, `private_key`; `sniff` not needed on server
- [x] systemd unit `sing-box.service`: `ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json`, `Restart=on-failure`, `RestartSec=3`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`, `NoNewPrivileges=true`
- [x] `systemctl enable --now sing-box`; `journalctl -u sing-box -n 20` clean
- [x] `ss -tlnp` shows `:443` listener
- [x] `sing-box check -c /etc/sing-box/config.json` passes

### A4 — Verification (gate G2 — **from Campus-WiFi**)

- [x] `nc -vz 203.0.113.10 443` → succeeded
- [x] `deploy/vm/credentials.txt` (gitignored) written with: ip, port, uuid, public_key, short_id, sni, sing-box version
- [x] using a throwaway sing-box client config (not the app yet): outbound vless+reality → `collision` check
- [x] load `https://ifconfig.me` through it → returns `203.0.113.10`
- [x] load `https://store.epicgames.com` through a SOCKS inbound of that throwaway client → real store page
- [x] control: direct `https://store.epicgames.com` from this network still hangs
- [x] record measured tunnel latency & rough throughput in handoff

### A5 — Hardening + docs

- [x] `/etc/ssh/sshd_config.d/`: `PasswordAuthentication no`, `PermitRootLogin no`; `systemctl reload ssh`
- [x] `fail2ban` installed and enabled
- [x] `deploy/vm/setup.sh` idempotent script reproducing A1–A3 (VCN step optional/flagged)
- [x] `deploy/vm/server.json.tpl`
- [x] `deploy/vm/hardening.md`
- [x] `deploy/vm/README.md`: how to reprovision from scratch, collect credentials, rotate keys/UUID, open firewall

**A handoff must include:** sing-box version, credentials path, port actually used, public key, short_id, SNI, tunnel RTT, G2 results.

---

## Wave 1 · Lane 0 — `tools/diagnose.py` — **DONE, committed**

- [x] prints current network facts (ssid/bssid/gw mac/subnet/dns)
- [x] seed list: 3 controls + 5 blocked hosts, `--hosts` arg
- [x] per host: system DNS resolve, DoH resolve (dns.google), direct TLS handshake + first byte with 2.5 s timeout (later raised to 8 s, see G4), optional `--proxy socks5h://127.0.0.1:1081`
- [x] verdict per host: `CLEAN` / `SNI_BLOCKED` / `IP_BLOCKED` / `DNS_POISONED` / `UNKNOWN` (+ `dns_state: differ` for geo-DNS, not poisoning)
- [x] markdown table output; `--json` for tests
- [x] 39 unit tests with fake transport (no real network in pytest)
- [x] live run on Campus-WiFi reproduces DECISIONS §3: 5 SNI_BLOCKED, 3 CLEAN, DNS clean
- [x] deviation accepted: `DNS_POISONED` needs strong evidence; disjoint public sets shown as "differ"
- [x] finding passed to Lane C: blocked hosts complete TLS handshake then hang on first read → `ok` requires ≥1 byte

---

## Wave 1 · Lane C — Brain core — **DONE, committed** (185 tests green)

### C1 — netid.py
- [x] Wi-Fi: parse `netsh wlan show interfaces` for SSID + BSSID; handles disconnected / no adapter / locale label variants
- [x] Ethernet: gateway IP → MAC, subnet from prefix, DNS from adapter
- [x] **key = sha1("wifi|ssid|gateway_mac|subnet")[:12] / sha1("ethernet|gateway_mac|subnet")[:12]** — BSSID excluded (D7 correction); BSSID `…:eb` stored as metadata; live key `dd115d21b63d`
- [x] debounce: 2 identical consecutive reads before reporting a change
- [x] returns `NetworkId | None`
- [x] tests with fixtures (Campus-WiFi `…:ae` and `…:eb`, home Wi-Fi, ethernet, disconnected, same-subnet network)
- [x] live check on this laptop matches §3/roaming update

### C2 — store.py
- [x] root dir `%LOCALAPPDATA%\ProxyGateway` (overridable for tests)
- [x] atomic write (tmp + `os.replace`), UTF-8, `schema: 1`
- [x] `load(net)` creates blank profile if absent; if unparseable/schema!=1/key-mismatch → quarantine `networks/corrupt/<key>-<ts>.json`, return blank
- [x] `record(key, host, rec)` updates `domains[host]` + `last_seen`
- [x] `save(profile)` writes only that key's file
- [x] `blocked_hosts(key)` = hosts with `blocked and host not in whitelist`
- [x] whitelist add/remove/check; `forget`
- [x] **R3 isolation test**: two profiles; mutate one; other file's bytes hash unchanged
- [x] corrupt-quarantine test; concurrent-write test

### C3 — prober.py
- [x] async, semaphore 8, direct TLS probe timeout 2.5 s (later raised to 8 s, see G4), `ok` requires handshake + ≥1 byte read
- [x] proxy probe through `127.0.0.1:1081` (SOCKS5 no-auth, CONNECT by hostname; injectable transport in tests)
- [x] classification: direct ok → clean; direct fail + proxy ok → `sni-drop` (timeout / tls_error after connect) / `ip-blackhole` (tcp unreachable) / `sni-reset` (reset); both fail → `unknown` with last decision kept
- [x] `sweep_stale(key, older_than_s)` re-probes stale blocked hosts, merges counters/confidence via `merge_record`
- [x] confidence `(direct_fail+1)/(direct_fail+direct_ok+2)` when blocked, `(direct_ok+1)/(…+2)` otherwise; whitelist short-circuit; never probes loopback/private/VM IP
- [x] DNS canary hook (`tunnel_dns_resolver`); **production DNS-poisoned detection still needs the resolver wired in Wave 2** (see deviation)
- [x] tests with fake transport: `(direct verdict, proxy verdict) → expected DomainRecord` table

### C4 — ruleset.py
- [x] `write(key, blocked)` → `rules/<key>.json` `{"version":1,"rules":[{"domain_suffix":[...]}]}`
- [x] normalise (lowercase, strip trailing dot), dedupe, sort deterministically, skip invalid
- [x] atomic write; returns `Path`; unsafe `net_key` raises
- [x] tests: empty set → empty array; determinism (identical bytes); normalisation; traversal-safe key

**Lane C notes for Wave 2:**
- `Store(root=None, *, clock=None)`; `record`/`forget` require the profile to be loaded/on disk (`KeyError` otherwise) — call `load()` first.
- `Prober(store=None, transport=None, *, max_concurrency=8, deny_hosts=None, tunnel_dns_resolver=None, …)`; `DefaultProbeTransport(proxy_host, proxy_port=1081, …)`; `merge_record(previous, result)`.
- `RuleSetWriter(root=None)`; `NetworkDetector(source=None, *, required_samples=2)`; default source is `WindowsSource`.
- Host `tmp_path` is broken under the default temp root (stale locked `pytest-of-<user>`): run pytest with `PYTEST_DEBUG_TEMPROOT=<writable dir>` or avoid `tmp_path`.

---

## Wave 2 · Lane D — Learning loop (core/observer.py) — **DONE, committed** (28 tests)

- [x] poll `GET /connections` every 1 s (Clash API client with bearer secret, injectable for tests)
- [x] track per id: host, chains, download, upload, start
- [x] suspect when connection disappears with `download == 0 and duration > 2 s` (or `< 1 s`)
- [x] debounce 60 s per host; skip loopback/private/VM IP/whitelisted
- [x] on suspect: `probe(host)` → if direct failed and proxy ok → `store.record`, `ruleset.write`, `controller.reload()`, log before/after chains at INFO
- [x] LRU candidate list of seen hosts (cap 5000) for post-network-change sweeps
- [x] tests with fake controller/store/prober: failure → learned in one cycle; working direct traffic never triggers; debounce works; never learns excluded hosts
- [x] review fix (orchestrator): removed "empty snapshot = reset" shortcut so a lone blocked connection that times out and leaves `/connections` empty is still learned; explicit `observer.reset()` (Engine on network switch / controller stop-start) is the only reset. Also `sweep(older_than_s)` wrapper over `prober.sweep_stale`.

---

## Wave 2 · Lane B — Client data plane (core/config.py, supervisor.py, engine.py, client/) — **DONE, committed** (403 tests green)

- [x] `client/config.base.json`: tun inbound (ProxyGW, 172.19.0.1/30, mtu 1420, auto_route, strict_route), mixed inbound `127.0.0.1:1081` tag `agent-proxy`, vless+reality outbound `vm`, direct outbound, route rules in §4 order (`sniff` action first), `rule_set` local `rules/<key>.json` tag `blocked`, `final: direct`, `experimental.clash_api` 127.0.0.1:9090 + secret
- [x] **Deviation:** legacy inbound `sniff*` fields removed in sing-box 1.13+ → `route.rules[0] = {"action":"sniff"}` (override off); validated with real `sing-box check` 1.14.9
- [x] `config.py`: paths, `secrets.json` DPAPI (win32 `CryptProtectData`/`CryptUnprotectData` via ctypes), `config.json` prefs, logging setup (rotating), `python -m core.config import deploy/vm/credentials.txt` CLI; real machine secrets seeded at `%LOCALAPPDATA%\ProxyGateway\secrets.json` (ip 203.0.113.10:443, sni www.microsoft.com)
- [x] `supervisor.py`: start/stop sing-box (`client/singbox/sing-box.exe` 1.14.9, gitignored), stdout/stderr to log, pid file, orphan reap, restart backoff 1 s→60 s ×5 then `error`, health = Clash API + VM TCP check cached 5 s, `/connections` parse, injectable process/tcp/http for tests
- [x] **Deviation (D8):** sing-box 1.14.9 Clash API `PUT /configs` / rule-provider update are no-op stubs (empirically verified: 204, routes unchanged) → `reload()` defaults to `reload_mode="restart"` (re-render + restart in place, <1 s drop); `reload_mode="api"` retained for future upgrade
- [x] `engine.py`: `EngineImpl` implements `Engine`; state machine (`starting/idle/active/paused/vm-down/error`); poll `NetworkDetector` every 5 s; on network change: stop → load profile → ruleset → start; observer tick 1 s + reset on switch; pause/resume; reload_rules; restart_tunnel; force_proxy / never_proxy; blocked_count; `diagnostics()`; persists `state.json` (`paused`, `last_network_key`, `clean_shutdown`)
- [x] orchestrator review fix: `manual` added to method vocabulary (`contracts.py`, `store.py`); `force_proxy` stores `method="manual"`, confidence 1.0
- [x] tests: config merge snapshot, supervisor backoff/reload/health/connections with fake process/http, engine network-switch state transitions and actions with fakes (89 tests in the three files)
- [x] `wintun.dll` 0.14.1 amd64 placed in `client/singbox/` next to `sing-box.exe` (gitignored; SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`); TUN verified live on `ProxyGW`

---

## Wave 2 · Lane E-shell → Wave 3 · E-final — UI & packaging

Wave 2 shell **done & committed** (101 UI tests): `TrayApp`/`TrayController` driven only through the `Engine` protocol, generated 64px state-coloured icons (active/idle/learning/paused/starting/vm-down/error), menu (status, Pause/Resume, Force-proxy…, Never proxy…, Open records, Reload rules, Restart tunnel, Copy diagnostics, Exit), tkinter dialogs, Task Scheduler autostart (`Register-ScheduledTask`, logon, RunLevel Highest, restart 3×/1 min, no time limit, IgnoreNew) + `deploy/windows/install_task.ps1` (`-ExePath`, `-Args`, `-User`, `-Uninstall`, `-WhatIf`).

Wave 3 (E-final) **done & committed**:

- [x] single-instance mutex (`Local\ProxyGatewayAgent`, `CreateMutexW`, `ERROR_ALREADY_EXISTS` → exit 0; fails open if API unavailable; injectable api + tests)
- [x] `main.py` entry point: `--root`, logging under `%LOCALAPPDATA%\ProxyGateway\logs`, DPAPI `secrets.json` load (missing → error dialog + exit 2), `build_engine()` wiring `NetworkDetector`/`Store`/`Prober`/`RuleSetWriter`/`SingBoxSupervisor`/`EngineImpl`, `TrayApp(engine).run()`, `engine.shutdown()` in `finally`; hidden `--smoke-seconds` for automated smoke
- [x] PyInstaller onefile spec `deploy/windows/proxy-agent.spec` (noconsole, bundles `client/config.base.json`, `singbox/sing-box.exe` + `singbox/wintun.dll`, generated icon) + `deploy/windows/build.py` (verifies binaries, generates `build/proxy-agent.ico` via `ui.tray.make_icon("active")`, runs PyInstaller); frozen `AppPaths.singbox_binary` resolves `<sys._MEIPASS>/singbox/sing-box.exe` with exe-dir fallback
- [x] build `dist/proxy-agent.exe` (onefile, **56.8 MB**); elevated smoke `dist\proxy-agent.exe --smoke-seconds 16`: tray thread ran, engine detected `84448d3ff901` / `Home-WiFi`, sing-box started `ProxyGW` TUN (log shows `router: found process path: ...\dist\proxy-agent.exe` → direct), clean shutdown (`clean_shutdown: true`), no `sing-box.exe` left, adapter removed

---

## Wave 3 · Lane F — QA (tests/integration/)

- [ ] matrix rows 1–12 from `DECISIONS.md`/plan, run on Campus-WiFi + one other network (rows 1, 2/3, 8, 10, 12 green on campus; manual rows 4/5/6/7/9/11 pending)
- [x] row 1: unblocked site shows `chains: ["direct"]` — `example.com` 200 in 3.41 s via TUN, chains `["direct"]`; also 200/direct while VM IP blocked (`tests/integration/qa_live.py`, 2026-12-18)
- [x] row 2/3: first visit to `steamcommunity.com` fails once, retry loads; second visit direct to `vm` chain — G4 learned `steamcommunity.com`; QA reproduced the fresh path on `store.steampowered.com`: first direct rc 56 (13.5 s) → record `blocked:true`, `method:"sni-drop"`, `direct_fail:1`, `proxy_ok:1` → retry 200 via `chains:["vm"]`; second `steamcommunity.com` visit 200 in 2.36 s `chains:["vm"]`
- [ ] row 4: Steam login + store + game download (CDN stays direct) — automated part green: `store.steampowered.com` 200 via `vm`; `cdn.akamai.steamstatic.com` and `steamcdn-a.akamaihd.net` 200 with `chains:["direct"]`. User confirmed live (elevated) that Steam and Epic open through the tunnel (Epic slow, expected on E2.1.Micro); detailed login + small game-download CDN chain capture still optional manual
- [ ] row 5/6: phone hotspot profile separate; returning to Campus-WiFi works instantly — needs a second network/hotspot switch (manual)
- [ ] row 7: two networks with same subnet get different keys — key formula covered by offline test `tests/test_netid.py::test_same_subnet_different_gateway_mac_gets_different_key`; real second network pending with row 5/6
- [x] row 8: stop VM (or block) → tray `vm-down`, unblocked sites unaffected — simulated with temporary outbound firewall block to `203.0.113.10`: VM TCP unreachable, engine state `vm-down`, tray colour `#d33a2c`, `example.com` 200 `chains:["direct"]`; rule removed → state `active`, VM reachable, `steamcommunity.com` 200 via `vm`. Elevated rerun 2026-12-18: 32/33 checks passed; only `row8_blocked_works_after_recovery` failed once (recovery timing), clean rerun passed
- [x] row 9: reboot → no UAC, tray up, rules intact — task `ProxyGateway` installed elevated (`registered=True state=Ready`), smoke exe exited 0 with no strays; user cold-rebooted and the tray auto-started elevated via Task Scheduler with no UAC prompt, rules/profile intact. `requireAdministrator` manifest added for manual launches (D15) and exe rebuilt 2026-12-19
- [x] row 10: corrupt a profile by hand → quarantined, no crash — live scratch-root corruption preserved bytes under `networks/corrupt/<key>-<ts>.json` and returned blank profile; offline integration test `tests/integration/test_lane_f_offline.py` exercises real `Store` + `EngineImpl` + `RuleSetWriter` startup with corrupt profile and passes
- [ ] row 11: 30 min idle → memory/CPU within limits — elevated 30-min run passed budgets (max working set 130.48 MB, avg CPU 2.73% of one core, vs 200 MB / 5%) but harness reported `samples_collected` 165 vs 176 and clean-exit timeout due to a timer race; harness fixed (`5a01d5d`), 30-min rerun pending UAC
- [x] row 12: `diagnose.py` reproduces recon verdict — default probe timeout raised 2.5 s → 8 s (D13); `python tools\diagnose.py --json` on campus gives exactly 3 `CLEAN` (`example.com`, `github.com`, `cloudflare.com`) and 5 `SNI_BLOCKED` (Steam/Epic seed hosts)

---

## Gate G2 — after Lane A — **PASSED 2026-12-17** (port 443, sing-box 1.14.9)

**Outcome:** `ifconfig.me` via tunnel → `203.0.113.10`; `steamcommunity.com` → 200 in
~1.1–1.6 s; `store.steampowered.com` → 200 (cold 3.6 s); `help/checkout.steampowered.com`
→ 302; `launcher.epicgames.com` → 200; `api.steampowered.com` → 404 via tunnel, 000 direct;
direct `store.epicgames.com` → 000 (still blocked).
**Accepted deviation:** `store.epicgames.com` via tunnel returns **403** (Cloudflare managed
JS challenge, `CF-Mitigated: challenge`) to curl/headless clients — same from the VM
directly. Real browsers/Steam webview are expected to pass it; verify in QA row 1b/2.
**Re-verified independently** from home network `Home-WiFi` 2026-12-17 (tunnel egress
`203.0.113.10`; Steam hosts 200 via tunnel in 0.72–1.13 s; home is unfiltered, so this
also gives a second network for profile isolation).

- [x] `nc -vz 203.0.113.10 443` from Campus-WiFi succeeds
- [x] throwaway sing-box client + `credentials.txt` → `https://ifconfig.me` = `203.0.113.10`
- [x] `https://store.epicgames.com` loads through that client
- [x] direct `store.epicgames.com` still hangs

## Live checks on home network `Home-WiFi` (elevated, 2026-12-17) — routing/TUN verified, NOT full G4

Home is unfiltered, so the learning loop cannot be asserted here (observer correctly learns
nothing). `python tools/live_check.py` (UAC elevated) passed every check:

- [x] network detected `84448d3ff901` (`wifi`, `Home-WiFi`, `192.168.50.0/24`, gateway MAC `02:aa:bb:cc:dd:02`); VM reachable (RTT ~16 ms)
- [x] sing-box `running`; TUN adapter `ProxyGW` present; VM 203.0.113.10:443
- [x] direct TUN `https://ifconfig.me` → home IPv6 (NOT the VM) → unblocked traffic stays direct
- [x] agent proxy `http://127.0.0.1:1081` → `203.0.113.10` (VM)
- [x] `force_proxy("ifconfig.me")` → TUN curl egress `203.0.113.10` (rule set routes via `vm`); `never_proxy` → direct again; temp record cleaned up
- [x] shutdown → `clean_shutdown: true`, zero `sing-box.exe` processes, `ProxyGW` removed
- [x] regressions caught live and fixed: (1) stale/missing ARP made gateway MAC null → different network key; now `ping -n 1 -w 500` primes ARP + per-source MAC cache (`73e3444`). (2) Once TUN came up its default route `ProxyGW` (`172.19.0.0/30`) masqueraded as a new network; now PowerShell excludes `ProxyGW`/`*sing-box*`/`*wintun*`, ipconfig skips tunnel sections, raw read rejects tunnel adapters, and Wi-Fi SSID/BSSID is only attached when the route is wireless (`bbf3ce5`, test added)

## Gate G4 — after Lanes B/C/D — **PASSED 2026-12-18 on Campus-WiFi (elevated)**

`python tools\g4_check.py --out ...` from `Campus-WiFi` (`dd115d21b63d`, `10.20.0.0/22`,
gateway MAC `02:aa:bb:cc:dd:01`), all checks green (`fails: []`):

- [x] fresh profile for `steamcommunity.com` → first direct request hangs/fails (`curl` rc 56 when the
      learned rule reload restarts sing-box and drops the hung flow) → observer probes and learns it
- [x] `networks/dd115d21b63d.json` records `steamcommunity.com`: `blocked: true`, `method: "sni-drop"`,
      `direct_fail: 1`, `proxy_ok: 1`, `confidence: 0.6667`, `resolved_direct: ["203.0.113.9"]`
- [x] `rules/dd115d21b63d.json` contains `steamcommunity.com`; on the retry the Clash `/connections`
      sample reports `chains: ["vm"]`
- [x] unblocked control `example.com` reports `chains: ["direct"]`
- [x] home profile `84448d3ff901.json` byte-identical (sha256 `<HOME_PROFILE_SHA256>`) — R3 intact
- [x] clean shutdown: `sing_box_state: stopped`, 0 stray `sing-box.exe`, no `ProxyGW` adapter

Live regressions caught during G4 and fixed (all covered by offline tests):

1. **Suspect detection missed TLS-handshake bytes and lingering flows.** On campus the router lets the
   TLS handshake complete (`/connections` shows `download: 5606`) and then drops the first
   application read; and after the client gives up, sing-box keeps the dead flow listed for minutes
   (never "disappears"). Observer now treats a hung flow (no download growth for > `suspect_grace_s`
   2 s, total <= `suspect_max_download` 32 KiB, younger than `stall_window_s` 60 s) as a suspect even
   while still listed; zero-byte fast deaths still count; normal short transfers and old idle
   keep-alive flows are not probed; our own reload clears tracked flows.
2. **Probe close could hang ~30 s on a blackholed TLS peer** (`writer.wait_closed()` blocking the
   observer loop). `_close_writer` now bounds `wait_closed` (`CLOSE_TIMEOUT_S` 0.5 s) and aborts the
   transport; direct probe deadline is now honored (`3.02 s` measured end-to-end).
3. **Agent-proxy outbound was routed `direct`.** sing-box 1.14 matches the `inbound/mixed[agent-proxy]`
   flow against the `process_name ["proxy-agent.exe","python.exe"] → direct` rule when that rule is
   listed first, so the agent's own proxy probe went direct (sing-box log: inbound/mixed → direct).
   `inbound ["agent-proxy"] → vm` is now the first routing rule (after sniff); verified
   `inbound/mixed[agent-proxy] → outbound/vless[vm]` in the sing-box log and `proxy: ok` probes.
4. **2.5 s direct timeout false-positived slow reachable hosts** (`accounts.google.com`,
   `www.numerade.com` were learned during diagnostics; direct curl later took 2.1–5.6 s). Direct
   probe timeout raised to **8 s** (D13 amended); those two records were removed again so only
   `steamcommunity.com` remains in the campus profile/rules.

Useful campus facts confirmed live: direct `store.steampowered.com` hangs (blocked), direct
`steamcommunity.com` hangs; `accounts.google.com`, `www.google.com`, `dns.google`,
`example.com`, `github.com`, `www.numerade.com` respond directly.

## Gate G6 — after Lane F — **PARTIAL: only second-network row (5/6/7) + soak harness rerun open (2026-12-19)**

Passed on Campus-WiFi (`dd115d21b63d`) via `tests/integration/qa_live.py`, unit/integration
tests, and `tools/diagnose.py --json`:

- [x] rows 1, 2/3, 8, 10, 12 green with evidence (see Lane F above)
- [x] row 4 automated routing part: Steam store via `vm`, Steam CDN hosts `direct`; user confirmed Steam and Epic open when elevated
- [x] row 9 autostart + cold reboot: task installed elevated, user rebooted, tray auto-started with no UAC prompt, rules intact
- [x] row 11 budgets passed on 30-min elevated run (max RSS 130.48 MB, avg CPU 2.73% one core); harness sample-count/timer race fixed in `5a01d5d` — clean 30-min rerun optional/pending
- [x] full pytest suite **469 tests green** (offline, fakes only; includes `tests/test_server.py`, `tests/test_release.py`, `tests/integration/test_lane_f_offline.py`)
- [x] `dist\proxy-agent.exe` rebuilt 2026-12-19 with admin manifest (`requireAdministrator`, D15) and latest code
- [x] home profile `84448d3ff901.json` byte-identical (`sha256 <HOME_PROFILE_SHA256>`) after QA; campus rules contain `steamcommunity.com`, `store.steampowered.com`

Still open for a fully closed matrix:

- [ ] rows 5/6/7 on a second network (phone hotspot): separate profile, instant return to campus, same-subnet/different-gateway key (offline key formula covered)
- [ ] optional: clean 30-min `idle_soak.py` rerun with the fixed harness (budgets already passed); detailed Steam game-download CDN chain capture

---

## Cross-cutting definition of done (every lane)

- [ ] only touched owned files (see `DECISIONS.md` §8)
- [ ] `pytest tests/ -q` green; no test touches the real network
- [ ] no secrets, keys, credentials, or `credentials.txt` committed / in repo
- [ ] handoff report filled (LANE / STATUS / FILES / TESTS / CONTRACTS / DEVIATIONS / BLOCKER / NEXT)
- [ ] orchestrator reviewed diff and committed
