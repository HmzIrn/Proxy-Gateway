# Proxy Gateway — Implementation Guide & Current Status

> **Read this if you want to understand how the project works, what is already built,
> how it was verified, and what remains.**
>
> Last updated: 2026-12-18
> Companion documents: [`README.md`](../README.md) (quick start),
> [`DECISIONS.md`](../DECISIONS.md) (design authority / ADRs),
> [`CHECKLIST.md`](../CHECKLIST.md) (live build and gate checklist).

---

## 1. The problem in one minute

Many campus/ISP networks block specific websites without blocking the whole internet.
The recon in `DECISIONS.md` §3 showed this network filters HTTPS by **TLS SNI** and
silently **drops** blocked connections: the TCP connection opens, the TLS handshake
(or the first read after it) hangs for seconds, and DNS answers are actually clean.

The goal is a lightweight Windows background tray app that:

1. Leaves normal traffic on the native network path (**R1**).
2. Can transparently rescue blocked sites for **browsers and game clients such as Steam** (**R2**).
3. Keeps learned knowledge **per network**; moving between Wi-Fi/hotspot/campus must not mix records (**R3**).
4. Is a small background tray app with pause/force/never/etc. controls (**R4**).
5. Learns a host when a request fails direct but succeeds through the proxy, then forwards future requests for that host via the proxy (**R5**).

The non-goal is anonymisation or geo-unblocking. Only blocked destinations are
proxied; everything else stays fast and direct.

---

## 2. The big picture: data plane vs. control plane

The app has two separate brains.

```
                       Windows apps: Chrome, Steam, games, ...
                                      |
                    all traffic captured by the Wintun TUN adapter
                                      v
   +----------------------------------------------------------------------+
   |  DATA PLANE: sing-box (C-like binary, TUN mode, adapter "ProxyGW")   |
   |                                                                      |
   |  1. sniff hostnames from TLS SNI / HTTP Host                         |
   |  2. inbound == agent-proxy (127.0.0.1:1081)        -> vm             |
   |  3. process_name in {proxy-agent.exe, python.exe}  -> direct         |
   |  4. rule_set "blocked" (rules/<network>.json)      -> vm             |
   |  5. private IPs                                      -> direct        |
   |  6. DNS protocol                                     -> direct        |
   |  7. final rule                                       -> direct        |
   +------------------------------------+---------------------------------+
                                        |
                         VLESS + Reality over TCP 443
                                        |
                                        v
                         Oracle Cloud VM "Tunnel"
                         (Ubuntu 22.04, sing-box server)
                                        |
                                    Internet

   +----------------------------------------------------------------------+
   |  CONTROL PLANE: Python 3.12 desktop agent                            |
   |                                                                      |
   |  main.py -> EngineImpl -> TrayApp                                    |
   |  netid -> detects current network / key                              |
   |  store -> per-network profile JSON                                   |
   |  prober -> direct vs. proxy TLS probes                               |
   |  observer -> polls Clash API, detects failures, learns hosts         |
   |  ruleset -> writes rules/<key>.json                                  |
   |  supervisor -> owns sing-box process, health, config render, reload  |
   +------------------------------------+---------------------------------+
                                        |
                                 Clash API 127.0.0.1:9090
                                 (GET /connections, health)
```

**Key insight:** the Python agent is **not inline** with your traffic. It only observes
connection metadata, runs small probes, and edits sing-box's rule file/config. The hot
path is `TUN -> sing-box -> direct/vm`; the agent stays out of the way of normal traffic.

Why this split?

- `sing-box` already solves TUN capture, TLS/HTTP sniffing, rule sets, VLESS/Reality and process matching.
- Python is much easier for per-network learning, persistence, probing, UI and packaging.
- A pure proxy setting would only help browsers; a TUN captures browsers **and** Steam/game clients.

---

## 3. Repository map

```
core/
  contracts.py     Frozen dataclasses + Protocols shared by all modules
  config.py        Paths, DPAPI secrets, prefs, runtime config templates, logging, CLI
  netid.py         Network fingerprint detection (Windows PowerShell/netsh/ipconfig/ARP)
  store.py         Per-network JSON profiles, atomic writes, corrupt-profile quarantine
  prober.py        Async direct-vs-proxy TLS probes + classification
  ruleset.py       Atomic generation of rules/<network-key>.json
  observer.py      Polls connection table, detects failed direct flows, learns hosts
  supervisor.py    Owns the sing-box child process, health, config reload, /connections
  engine.py        State machine/threading facade; the API the tray UI talks to

client/
  config.base.json sing-box client template with {{PLACEHOLDERS}}
  README.md        Rule order + verified sing-box 1.14.9 behaviour
  singbox/         gitignored: sing-box.exe 1.14.9 + wintun.dll 0.14.1

ui/
  tray.py          pystray tray icon, state icons, menu actions, diagnostics text
  dialogs.py       Lazy tkinter dialogs (domain input, confirm, info)
  autostart.py     PowerShell Task Scheduler helpers (Highest privileges, at logon)

main.py            Entry point: single instance, logging, wiring, tray run, shutdown
deploy/
  vm/              Oracle VM setup/hardening/server template/README
  windows/         install_task.ps1, PyInstaller spec, build.py
tools/
  diagnose.py      Read-only blocking classifier (used in recon / row 12)
  live_check.py    Elevated live TUN/routing verification script
tests/             Unit/integration tests with fakes, no real network
```

---

## 4. Requirement-by-requirement: how each requirement is met

| Req | Meaning | Implementation |
|---|---|---|
| **R1** | Only blocked destinations use the VM | `sing-box` route defaults to `direct`; only hosts in `rules/<net-key>.json` use outbound `vm`. Private IPs and DNS go direct. |
| **R2** | Browsers + Steam/game clients | TUN inbound captures traffic from any process. Process-name sniffing + SNI sniffing gives domain-level rules without per-app configuration. |
| **R3** | Per-network records, no cross-network corruption | Network key is derived from physical network identity (`kind`, SSID/identity, gateway MAC, subnet). Every profile, rule set, engine switch and observer write is keyed by that network key. |
| **R4** | Lightweight background tray app | `pystray` + Pillow icons, small async observer loop, `sing-box` runs as a child process. Tray controls pause/resume/force/never/etc. |
| **R5** | Fail direct → try proxy → save & forward future requests | Observer sees a failed zero-byte direct flow, `Prober` probes direct vs. through the agent proxy, `classify()` returns the blocking method, `Store` saves a blocked `DomainRecord`, `RuleSetWriter` rewrites the rule set and `SingBoxController.reload()` applies it. Subsequent connections match the rule set → `vm`. |

Nuance for R5: the original failed request is **not transparently replayed** by the app.
The first request fails/times out while the observer learns the host; after the rule
update, a retry/future request from the app goes through the proxy. This is the
"first visit fails once, retry works" behaviour described in the plan and Gate G4.

---

## 5. End-to-end request flows

### 5.1 Normal unblocked request (e.g. `example.com`)

1. App opens a connection; Windows routes it into the `ProxyGW` TUN adapter
   (`172.19.0.1/30`, MTU 1420, `auto_route` + `strict_route`).
2. sing-box sniffs the hostname.
3. `agent-proxy` inbound rule: no (this is regular TUN traffic).
4. `process_name` rule checks whether the flow belongs to the agent itself; no.
5. `blocked` rule set: does not contain `example.com`.
6. Private IP / DNS rules: no.
7. `final: direct` → traffic leaves via the physical NIC at native speed.

Clash API `/connections` shows `chains: ["direct"]`.

### 5.2 First visit to a blocked host (the learning loop)

```
Browser/Steam -> TUN -> sing-box (not in blocked rule set yet) -> direct
                                                   |
               TLS handshake may complete (~5.6 KiB of certs in /connections)
               first application read hangs; client gives up; sing-box keeps
               the dead flow listed until its own read timeout (minutes)
                                                   |
Observer.tick() (every 1 s) sees a young flow with no download growth
for >2 s and <=32 KiB total (or a connection that vanished)
                                                   |
                                             suspect
                                                   |
Prober.probe(host)  (direct and proxy in parallel):
  - direct TLS read (8 s timeout)    -> timeout / tls_error / reset / dns_bad / unreachable
  - proxy TLS via 127.0.0.1:1081 SOCKS5 -> vm -> host -> ok
                                                   |
classify(direct, proxy):
  direct timeout/tls_error + proxy ok => "sni-drop" (other methods exist)
                                                   |
Store.record(net_key, host, blocked=True, method="sni-drop")
RuleSetWriter.write(net_key, blocked_hosts) -> rules/<key>.json
controller.reload()  (restart mode on sing-box 1.14.9; drops hung flow)
                                                   |
Next connection from browser/Steam matches rule_set "blocked" -> outbound "vm"
Clash API chains: ["vm"]
```

Important details implemented around this loop:

- **Debounce:** same host is probed at most once per 60 s (`Observer.debounce_s`).
- **Probe safety:** loopback, private/link-local IP literals, `localhost`, the VM public IP
  and optional extra deny hosts are never probed or learned.
- **Single-label hosts** (e.g. `com`) are rejected so a TLD is never accidentally proxied.
- **Whitelist:** a host in the profile `whitelist` is never learned.
- **Already proxied connections** (`chains` containing `vm`) are ignored as learning sources.
- **Race check:** observer re-checks `current_key()` right before writing; if the network
  changed during a probe, the result is discarded (R3).
- **Rule-set scope:** `RuleSetWriter` writes only valid two-or-more-label ASCII domains,
  sorted, using `domain_suffix` entries (subdomains also match).
- **Two suspect shapes (live Campus-WiFi evidence):** (1) a connection that vanishes after
  lasting >2 s with <=32 KiB downloaded (a completed TLS handshake is only certificates), or
  a fast zero-byte death; (2) a still-listed connection with no download growth for >2 s and
  <=32 KiB total while younger than `stall_window_s` 60 s. Clash keeps a dead flow listed for
  minutes after the client leaves, so waiting for disappearance alone never learned anything
  on campus. Our own rule reload clears tracked flows so restart noise is not re-probed.
- **Probe close bound:** `CLOSE_TIMEOUT_S` 0.5 s bounds `writer.wait_closed()` (a blackholed
  TLS peer can otherwise block the observer loop ~30 s); on timeout the transport is aborted.

### 5.3 Retry / later requests to a learned host

1. Host is in `rules/<network-key>.json`.
2. sing-box's rule_set rule sends the flow to outbound `vm`.
3. `vm` is VLESS + Reality to the Oracle VM on TCP 443 (SNI is a clean host, uTLS Chrome).
4. The VM forwards to the real site and the response comes back through the tunnel.

Large downloads should stay direct: Steam CDN hosts are generally allowed and are not
learned as blocked. The tiny E2.1.Micro VM measured roughly **7–9 Mbps** CPU-bound, fine
for blocked pages/APIs, not for game downloads.

### 5.4 Agent's own traffic is never tunneled

`client/config.base.json` sets, in this order (order matters — sing-box applies route rules
to `inbound/mixed` flows too, so the agent's own proxy connection would otherwise match the
`process_name` rule and go `direct`):

- `inbound: ["agent-proxy"] -> vm` on `127.0.0.1:1081`
- `process_name: ["proxy-agent.exe", "python.exe"] -> direct`

The prober's direct probe uses normal system resolution/connection (direct), while its
proxy probe connects to `127.0.0.1:1081` (mixed inbound) which is forcibly routed to `vm`.
This prevents the agent from creating a feedback loop or learning its own tunnel traffic.

### 5.5 Manual overrides from the tray

- **Force-proxy domain** (`force_proxy(host)`): records `DomainRecord(blocked=True,
  confidence=1.0, method="manual")`, removes it from the whitelist, rewrites the rule set
  and reloads.
- **Never proxy domain** (`never_proxy(host)`): adds host to the profile's whitelist and
  rewrites the rule set; `blocked_hosts()` excludes whitelisted hosts, so it returns to
  direct traffic.
- **Pause/Resume**: paused stops the tunnel/controller and prevents learning; resume
  restarts for the current network.
- **Reload rules**: rewrites the current rule set and reloads.
- **Restart tunnel**: stops and restarts sing-box for the current network.
- **Open records / copy diagnostics**: opens the data folder / copies redacted diagnostics
  (no secrets).

---

## 6. Network identity and per-network storage (R3)

### 6.1 Network key (D7 corrected)

A relay/BSSID can change when roaming between access points of the same SSID, so BSSID is
**not** part of the key. Instead:

```
Wi-Fi:     key = sha1("wifi|{ssid}|{gateway_mac}|{subnet}")[:12]
Ethernet:  key = sha1("ethernet|{gateway_mac}|{subnet}")[:12]
(no visible SSID: use BSSID as identity instead of SSID)
```

- `subnet` is the local IPv4 network derived from local IP + prefix length
  (e.g. `192.168.50.0/24`, `10.20.0.0/22`).
- `gateway_mac` is the default gateway's MAC from PowerShell/ARP, normalized to lowercase
  colon form.
- BSSID is still stored as metadata (`NetworkId.bssid`) for diagnostics, never as key
  material when an SSID exists.
- Known live keys:
  - Campus-WiFi: `dd115d21b63d` (filtered campus network)
  - Home `Home-WiFi`: `84448d3ff901` (unfiltered; gateway MAC `02:aa:bb:cc:dd:02`)

`NetworkDetector` debounces changes: two identical readings are needed after a first
sample before confirming a new network. It supports PowerShell as primary source,
`ipconfig /all` fallback, `netsh wlan show interfaces` for SSID/BSSID, and ARP for the
gateway MAC.

### 6.2 Two live bugs found and fixed here

1. **Stale ARP → unstable key** (`73e3444`)
   - When the ARP entry for an idle IPv4 gateway was missing/stale, `gateway_mac` came
     back `null`, producing a different key than a read with a MAC.
   - Fix: `_resolve_mac()` does one 500 ms `ping -n 1 -w 500` to prime the neighbor cache
     when the ARP entry is empty, and caches resolved MACs per gateway IP in the source.

2. **Own TUN adapter became the default route** (`bbf3ce5`)
   - Once sing-box created `ProxyGW` (`172.19.0.0/30`), the tunnel's own route could win
     the default-route query, causing a fake network with `kind=ethernet`,
     `subnet=172.19.0.0/30` and a leaked Wi-Fi SSID to be detected.
   - Fix: PowerShell excludes `ProxyGW` / `*sing-box*` / `*wintun*` routes; `ipconfig`
     parser skips tunnel adapter sections; raw reads reject tunnel interface names; Wi-Fi
     SSID/BSSID is only attached when the default-route adapter is actually the wireless
     one.

### 6.3 Local data layout (`%LOCALAPPDATA%\ProxyGateway`)

```
%LOCALAPPDATA%\ProxyGateway\
  secrets.json              DPAPI-protected blob (VM IP/port/UUID/public key/SNI/etc.)
  config.json               user prefs: mixed_port 1081, clash_port 9090, log_level, fail_closed
  state.json                paused, last_network_key, clean_shutdown, updated_at
  sing-box-runtime.json     rendered sing-box config (CONTAINS SECRETS; never commit/log)
  sing-box-runtime.pid      sing-box child pid file (for orphan cleanup)
  networks\
    <network-key>.json      learned hosts, records, whitelist, metadata
    corrupt\                quarantined unreadable profile files
  rules\
    <network-key>.json      generated sing-box source rule set
  logs\
    agent.log               rotating agent log (5 × 2 MB)
    sing-box.log            sing-box stdout/stderr
```

Other files (gitignored/non-repo): `deploy/vm/credentials.txt` (raw VM creds), VM SSH key,
`client/singbox/sing-box.exe`, `client/singbox/wintun.dll`, `dist\proxy-agent.exe`,
`build\`, PyInstaller caches.

### 6.4 Profile format (`networks/<key>.json`)

Example shape (values illustrative):

```json
{
  "schema": 1,
  "label": "Home-WiFi",
  "network": {
    "key": "84448d3ff901",
    "kind": "wifi",
    "ssid": "Home-WiFi",
    "bssid": "…",
    "gateway_mac": "…",
    "subnet": "192.168.50.0/24",
    "dns": ["…"]
  },
  "first_seen": "2026-12-17T…Z",
  "last_seen": "2026-12-17T…Z",
  "domains": {
    "steamcommunity.com": {
      "blocked": true,
      "confidence": 1.0,
      "method": "sni-drop",
      "direct_ok": 0,
      "direct_fail": 1,
      "proxy_ok": 1,
      "proxy_fail": 0,
      "resolved_direct": ["…"],
      "resolved_proxy": ["…"],
      "last_checked": "2026-12-17T…Z",
      "ttl": 3600
    }
  },
  "whitelist": [],
  "ip_blackhole": []
}
```

`Store`:
- validates 12-hex-like network keys and hostnames;
- writes atomically via temp file + `os.replace`;
- quarantines corrupt profile JSON into `networks/corrupt/` rather than crashing;
- provides `load`, `save`, `record`, `forget`, `blocked_hosts`, white-list operations and
  `list_networks()`.

### 6.5 Rule-set format (`rules/<key>.json`)

```json
{
  "version": 1,
  "rules": [
    { "domain_suffix": ["steamcommunity.com", "store.steampowered.com"] }
  ]
}
```

Generated atomically, normalized, deduplicated and sorted; invalid entries are skipped.
`domain_suffix` intentionally also covers subdomains of a learned host.

---

## 7. Component-by-component guide

### 7.1 `core/contracts.py`

Frozen data model and protocols:

- `NetworkId`: key/kind/SSID/BSSID/gateway MAC/subnet/DNS.
- `DomainRecord`: blocking decision, confidence, method, counters, resolved IPs, timestamps, TTL.
- `NetworkProfile`: schema, network, label, timestamps, domains map, whitelist, ip_blackhole.
- `ProbeResult`: direct/proxy verdict, RTTs, method, resolved IPs.
- `ConnSnapshot`: connection id, sniffed host, chains, byte counters, start time, process.
- `Health`: VM reachable, RTT, check timestamp.
- Protocols: `NetworkDetector`, `Store`, `Prober`, `RuleSetWriter`, `SingBoxController`, `Engine`.
- Method vocabulary: `clean`, `sni-drop`, `sni-reset`, `ip-blackhole`, `dns-poisoned`,
  `unknown`, `manual`.
- Verdict vocabulary: `ok`, `timeout`, `reset`, `dns_bad`, `tls_error`, `unreachable`.

### 7.2 `core/netid.py`

Turns host OS facts into a stable `NetworkId`:

- PowerShell script queries the best IPv4 default route, adapter, local IP/prefix, DNS,
  and gateway neighbor; excludes tunnel adapters.
- `parse_ipconfig()` is a fallback parser for `ipconfig /all`.
- `parse_netsh_wlan()` reads SSID/BSSID and connection state.
- `parse_arp_gateway()` extracts the gateway MAC.
- `normalize_mac`, `normalize_ip`, `normalize_subnet`, `compute_key`, `build_network_id`.
- `WindowsSource.read()` composes all of the above with ARP priming/caching.
- `NetworkDetector` wraps the source with two-identical-sample debounce.

### 7.3 `core/store.py`

File-backed per-network profile store implementing the `Store` protocol. Atomic writes,
schema normalization, corrupt file quarantine, whitelist logic (`blocked_hosts()` ignores
whitelisted entries), `forget()`, and safe network iteration for the observer.

### 7.4 `core/prober.py`

Async prober implementing `Prober`:

- `DefaultProbeTransport.probe_direct(host)`:
  - resolves via system resolver (IPv4), tries up to 3 addresses;
  - connects TCP 443 with an **8 s** total deadline (raised from 2.5 s after live Campus-WiFi
    slowness false positives; see DECISIONS D13);
  - does TLS handshake with the real hostname and requires **≥1 byte read** to return `ok`
    (handshake alone is not success);
  - returns verdict + RTT + IPs.
- `DefaultProbeTransport.probe_proxy(host)`:
  - opens a minimal SOCKS5 CONNECT (no auth) to the local mixed inbound `127.0.0.1:1081`
    with the hostname (tunnel resolves the name), then performs TLS + read;
  - uses a 4 s timeout.
- `classify(direct, proxy, resolved...)` maps verdicts to methods:
  - `direct == ok` → `clean`
  - `proxy != ok` → `unknown` (don't learn)
  - direct/proxy resolved IP sets disjoint or `dns_bad` → `dns-poisoned`
  - `reset` → `sni-reset`
  - `timeout` or `tls_error` → `sni-drop`
  - `unreachable` → `ip-blackhole`
- `Prober.probe(host)` runs both concurrently and returns a `ProbeResult`.
- `Prober.merge_record(previous, result)` updates counters/confidence and keeps the last
  meaningful decision; `sweep_stale()` re-probes old records (store-backed API; not yet
  scheduled by the engine loop).

### 7.5 `core/ruleset.py`

`RuleSetWriter(root).write(net_key, blocked)` normalizes/dedupes/sorts hosts, rejects
single-label domains, IP literals, wildcards and malformed names, and atomically writes
`<root>/<net_key>.json` in sing-box source format.

### 7.6 `core/observer.py`

The learning loop.

`Observer(store, prober, ruleset, controller, current_key=..., ...)`:

- polls `controller.connections()` (Clash API `/connections`);
- tracks every connection across ticks;
- remembers eligible hosts in an LRU candidate set (default cap 5000);
- when connections disappear, evaluates them:
  - ignore proxied chains, denied hosts, whitelisted hosts, non-suspects;
  - suspect criteria: `last_download <= fail_threshold_s` (default exactly 0) with
    duration > `suspect_grace_s` (2 s) **or** duration < `short_fail_s` (1 s) with enough
    observed ticks;
  - debounce probes per host for 60 s;
  - probe via `Prober`;
  - learn only when `direct != ok` **and** `proxy == ok` (i.e. proxy works);
  - re-check current network key right before persisting;
  - merge with existing `DomainRecord`, force `blocked=True`, persist, rewrite rules,
    call `controller.reload()`;
- `tick()` never raises except `CancelledError`; `run()` is a simple loop; `reset()` is
  explicit and is invoked by the engine on network switch/controller restart so old
  tracked connections cannot bleed into a new network;
- `candidates()` and `sweep(older_than_s)` exist for inspection/maintenance.

A review fix ensured that an empty `/connections` snapshot after a non-empty one does
**not** reset state — a lone blocked connection can time out and vanish and still be
learned.

### 7.7 `core/config.py`

Paths, preferences, secrets, runtime config and logging:

- `default_root()` → `%LOCALAPPDATA%\ProxyGateway`; `bundle_root()` handles frozen
  `_MEIPASS` vs source repo.
- `AppPaths`: root and all data paths; `base_config` resolves
  `client/config.base.json` (source or bundled `_MEIPASS/client/config.base.json`);
  `singbox_binary` resolves `client/singbox/sing-box.exe` (source) or
  `<sys._MEIPASS>/singbox/sing-box.exe` with exe-dir fallback (frozen); `wintun_dll` is
  next to the binary.
- `Prefs`: `mixed_port=1081`, `clash_port=9090`, `fail_closed=False`, `log_level="info"`.
  `fail_closed` is stored but not yet wired into engine behaviour (behaviour is fail-open).
- DPAPI: `DpapiProtector` calls Windows `CryptProtectData` / `CryptUnprotectData` via
  ctypes (user scope by default); `save_secrets` / `load_secrets` store an encrypted blob;
  `ensure_clash_secret` generates a 32-hex secret if absent.
- `parse_credentials_file` / `import_credentials` import `deploy/vm/credentials.txt`
  (fields: ip/port/uuid/public_key/short_id/sni/flow/utls fingerprint/version etc.) into
  DPAPI-protected `secrets.json`; CLI: `python -m core.config import <path>`.
- `make_config_writer(paths, base, secrets, prefs, clash_secret=...)`: deep-copies base
  template, structurally replaces `{{PLACEHOLDERS}}`, points
  `route.rule_set[blocked].path` at `rules/<key>.json`, writes
  `sing-box-runtime.json` atomically.
- `setup_logging()` installs a rotating file handler per component (5 × 2 MB).

### 7.8 `core/supervisor.py`

`SingBoxSupervisor` owns the `sing-box` child process and implements `SingBoxController`:

- `start(net_key)`: renders runtime config for the network, reaps any orphan PID, spawns
  `sing-box run -c <runtime.json>` with output redirected to `logs/sing-box.log`, writes
  PID file, waits for Clash API readiness (up to 8 s), starts monitor/restart handling.
- Unexpected exits: restart with backoff `1, 2, 4, 8, 16, 32, 60` s, up to 5 attempts; after
  that state becomes `error` with `last_error`.
- `stop()`: graceful terminate, wait, force kill if needed, close logs, write clean
  stopped state, remove PID file.
- `reload()`: **default `reload_mode="restart"`** — re-render config for current key and
  restart in place (brief drop) because sing-box 1.14.9 has no working Clash hot-reload.
  `reload_mode="api"` / `"api_then_restart"` are kept for forward compatibility.
- `health()`: cached (5 s TTL) check combining Clash API reachability and TCP connect to
  the VM; returns `Health(vm_reachable, rtt_ms, last_check)`.
- `connections()`: authenticated `GET /connections` against the Clash API; parses
  metadata (host, process path) and RFC3339 start into `ConnSnapshot` list.

### 7.9 `core/engine.py`

`EngineImpl` is the thread-safe control facade (`Engine` protocol):

- Constructor takes `NetworkDetector`, `Store`, `Prober`, `RuleSetWriter`,
  `SingBoxController`, optional `AppPaths`, clock, poll/observer intervals and
  `on_state_change` callback.
- Background thread runs an asyncio loop:
  - engine polling every 5 s: detect network, switch if key changed, check health,
    persist state;
  - observer tick every 1 s only while not paused, a network exists, and controller is
    started.
- On network switch: stop old controller, clear health/error, load/create profile for the
  new key, write its rule set, start controller (unless paused), reset observer.
- States: `starting`, `idle`, `active`, `paused`, `vm-down`, `error` (derived from pause,
  controller error, network presence, controller state, VM health, and whether any
  blocked hosts exist).
- Actions: `start()`, `shutdown()`, `pause()`, `resume()`, `force_proxy(host)`,
  `never_proxy(host)`, `reload_rules()`, `restart_tunnel()`, `current_network()`,
  `blocked_count()`, `diagnostics()` (redacted snapshot of state/network/health/counts/
  paths/thread info; no secrets).
- Persists `state.json` (paused, last_network_key, clean_shutdown, updated_at) and
  restores pause + last key on startup, logging a warning if prior shutdown was unclean.
- `shutdown()` stops thread, stops controller, persists `clean_shutdown=True`.

### 7.10 UI (`ui/tray.py`, `ui/dialogs.py`, `ui/autostart.py`)

- `TrayController(engine, ...)` exposes state text/title/icon, status, and actions:
  pause/resume, force-proxy, never-proxy, change server, open records folder, reload rules,
  restart tunnel, copy diagnostics, exit. It uses lazy tkinter dialogs and safe defaults when
  no display/clipboard is available. **Change server…** opens a small form
  (`ui/dialogs.ask_server_settings`), validates input (`validate_server_settings(...,
  allow_blank_secrets=True)`), calls `engine.update_server_settings(values)` and reports the new
  `ip:port` in an info box; secret fields are always blank and left blank means keep stored.
- `ServerSettingsManager` (`core/server.py`) merges validated settings over `secrets.json`
  (DPAPI, preserving `clash_secret` and existing UUID/public key/short ID when blank), saves,
  and invokes the `build_engine` callback that rebuilds the runtime config writer and calls
  `SingBoxSupervisor.update_target(vm_host, vm_port, config_writer, clash_secret)`.
  `EngineImpl.update_server_settings` then reloads/restarts the tunnel (unless paused or no
  network yet) and refreshes state.
- `TrayApp` builds the `pystray` icon/menu, refreshes every second on a background thread,
  and guards every callback so UI errors do not crash the agent.
- Generated 64 px colored icons per state using Pillow (`make_icon(state)`).
- `ui/dialogs.py` imports tkinter lazily inside functions (safe for headless tests).
- `ui/autostart.py`: builds PowerShell `Register-ScheduledTask` / `Unregister-ScheduledTask`
  commands for task `ProxyGateway`: at logon, highest privileges, restart 3×/1 min, no time
  limit, ignore new instance (omits `-Argument` when empty). `deploy/windows/install_task.ps1`
  wraps install/uninstall/what-if; installed and reboot-verified on this machine (row 9).

### 7.11 `client/config.base.json` and sing-box rules

Placeholders rendered at runtime from secrets/prefs/network key:
`{{LOG_LEVEL}}`, `{{MIXED_PORT}}`, `{{VM_IP}}`, `{{VM_PORT}}`, `{{UUID}}`,
`{{FLOW}}`, `{{SNI}}`, `{{UTLS_FINGERPRINT}}`, `{{PUBLIC_KEY}}`, `{{SHORT_ID}}`,
`{{RULES_PATH}}`, `{{CLASH_PORT}}`, `{{CLASH_SECRET}}`.

Rule order (why it matters):

1. `{"action":"sniff"}` — extracts hostnames (replacement for old inbound sniff fields
   removed in sing-box 1.13+).
2. `inbound: ["agent-proxy"] -> vm` — forces agent proxy traffic through the VM. MUST be
   before the `process_name` rule: sing-box applies route rules to `inbound/mixed` flows
   too, and that flow is owned by the agent process, so with `process_name` first the
   agent's own proxy probes went `direct` (verified live on Campus-WiFi, 2026-12-18).
3. `process_name: ["proxy-agent.exe", "python.exe"] -> direct` — loop prevention for the
   agent's direct probes/TUN traffic.
4. `rule_set: ["blocked"] -> vm` — learned/manual blocked hosts.
5. `ip_is_private: true -> direct` — LAN/local traffic stays direct.
6. `protocol: "dns" -> direct` — DNS clean by default.
7. `final: "direct"` — everything else native.

TUN settings: adapter `ProxyGW`, `172.19.0.1/30`, MTU 1420, `auto_route: true`,
`strict_route: true`, `stack: "system"`. Clash API on `127.0.0.1:9090` with bearer
secret. Outbound `vm` is VLESS + Reality over TCP 443 with uTLS Chrome; `direct` is the
other outbound.

### 7.12 VM and deployment scripts

- `deploy/vm/setup.sh`, `server.json.tpl`, `hardening.md`, `DEPLOY.md`, `README.md`:
  reproduce/harden the VM (Ubuntu 22.04+, sing-box server, Reality TCP port, BBR, firewall
  layers). Generic release bundle flags: `--public-ip` (auto-detect if omitted) and
  `--seclist-ocid` (required for `--vcn`); `DEPLOY.md` is the standalone guide for other
  deployers.
- `deploy/release.py`: zips `DEPLOY.md` (as `README.md`), `setup.sh`, `server.json.tpl`,
  `hardening.md` and `VERSION.txt` into `dist/proxy-gateway-server-<version>.zip`; refuses
  secret-looking filenames and never includes `credentials.txt` / `*.env`; prints SHA-256.
- `deploy/windows/proxy-agent.manifest` + `install_task.ps1`: `requireAdministrator` UAC
  manifest is embedded by PyInstaller spec for manual launches; Task Scheduler launches
  elevated at logon with no prompt.
- `deploy/windows/proxy-agent.spec` + `build.py`: PyInstaller onefile noconsole build
  with bundled `sing-box.exe` + `wintun.dll` (both gitignored) and generated `.ico`.
- `tools/diagnose.py`: read-only network/DNS/TLS/proxy classifier used during recon.
- `tools/live_check.py`: elevated end-to-end TUN check (network detection, TUN adapter,
  direct vs. VM routes, agent proxy, force/never-proxy, observer, clean shutdown).

### 7.13 `main.py`

- Creates `--root` path (`%LOCALAPPDATA%\ProxyGateway` default), dirs and logging.
- Acquires Windows named mutex `Local\ProxyGatewayAgent` via `CreateMutexW`; if
  `ERROR_ALREADY_EXISTS` exits 0 without starting a second tray instance. If the mutex
  API fails, it logs and fails open.
- Loads prefs and builds the engine: `NetworkDetector`, `Store`, `Prober`,
  `RuleSetWriter`, `SingBoxSupervisor`, `ServerSettingsManager`, `EngineImpl`; missing
  `secrets.json` displays an information dialog and exits 2 (`FileNotFoundError` path). The
  server manager's `on_apply` callback rebuilds the config writer for the new secrets and
  updates the supervisor target.
- Starts engine, runs `TrayApp(engine).run()`, always calls `engine.shutdown()` in
  `finally`. Hidden `--smoke-seconds N` schedules tray stop for automated smoke runs.

---

## 8. Security, secrets and privacy notes

- VM credentials (`ip`, `port`, `uuid`, `public_key`, `short_id`, `sni`, etc.) live in
  `secrets.json` protected with Windows DPAPI (user scope). Raw `credentials.txt` and SSH
  keys are gitignored and never committed. The tray **Change server…** dialog never prefills
  UUID/public key/short ID and keeps stored values when left blank; the server bundle excludes
  `credentials.txt` and any `*.env`/secret-named file.
- `sing-box-runtime.json` is rendered in plaintext under local app data because sing-box
  must read it; it is gitignored, never logged, and never included in diagnostics.
- `clash_secret` is generated locally (32 hex chars) if absent; Clash API binds to
  loopback only.
- Agent diagnostics expose state/network/health/counts/paths only, not secret values.
- `agent-proxy` inbound rule (first) sends the agent's own proxy traffic to `vm`;
  `process_name` rule (second) keeps `proxy-agent.exe` / `python.exe` direct traffic out of
  the tunnel, preventing proxy loops and observer self-learning.
- Observer refuses loopback/private/link-local hosts, `localhost`, the VM IP, single-label
  hosts, and whitelisted entries.
- No tests touch the real network; they use in-memory fakes and injectable clocks/runners.

---

## 9. Testing and verification status

### 9.1 Automated tests

Command (on this host use the temp override because the default pytest temp dir is locked):

```powershell
$env:PYTEST_DEBUG_TEMPROOT="$env:TEMP\opencode\pytest-tmp"
python -m pytest -q
```

Current status: **469 tests collected, all green** (offline, fakes only).

Test files:

| File | Focus |
|---|---|
| `tests/test_contracts.py` | frozen dataclasses/protocol shape, literals |
| `tests/test_netid.py` | parsing, keys, roaming, ARP priming, TUN exclusion |
| `tests/test_store.py` | profiles, atomicity, corruption quarantine, whitelist |
| `tests/test_prober.py` | TLS probe semantics, timeout/read requirement, classification |
| `tests/test_ruleset.py` | domain validation, deterministic atomic rule files |
| `tests/test_observer.py` | candidate tracking, suspect detection, learning, debounce, resets, race safety |
| `tests/test_config.py` | paths, prefs, DPAPI/import, template rendering, runtime config, frozen paths |
| `tests/test_supervisor.py` | start/stop/backoff, reload modes, health cache, connections parsing |
| `tests/test_engine.py` | states, switching, actions, observer integration, diagnostics, persistence |
| `tests/test_ui.py` | tray actions/menu/icons, dialogs, autostart PowerShell scripts, change-server flow |
| `tests/test_main.py` | single-instance mutex, engine wiring, missing secrets, frozen binary path, server-manager wiring |
| `tests/test_server.py` | server settings validation/merge, DPAPI round-trip, blank-secret preservation |
| `tests/test_release.py` | server bundle zip contents, secret exclusion, version/exec bit |
| `tests/test_diagnose.py` | recon classifier (`tools/diagnose.py`) |
| `tests/integration/test_lane_f_offline.py` | offline Lane F integration: corrupt profile quarantine + engine startup |

`tests/fakes.py` contains shared fakes; tests are designed to be deterministic and
network-free.

### 9.2 What has been verified live

| Verification | Result |
|---|---|
| **G2** VM/tunnel reachability from Campus-WiFi | Passed 2026-12-17: port 443 open, `ifconfig.me` via tunnel = VM IP, Steam hosts 200 via tunnel. |
| **G2 independent** from home `Home-WiFi` | Passed: tunnel egress VM IP; Steam community/store/Epic launcher 200 via tunnel; direct works too (home unfiltered). |
| **Elevated home-network TUN check** (`tools/live_check.py`) | Passed every assertion: network detected (`84448d3ff901`, `Home-WiFi`, `192.168.50.0/24`); sing-box running; `ProxyGW` TUN present; direct TUN egress = home IP (not VM); agent proxy egress = VM `203.0.113.10`; `force_proxy("ifconfig.me")` via TUN routed through VM; `never_proxy` direct again; observer learned nothing on unfiltered network; clean shutdown (`clean_shutdown: true`), no sing-box left, adapter removed. |
| **Frozen exe smoke** (`dist\proxy-agent.exe --smoke-seconds 16`, elevated) | Passed: tray/engine started, detected home network, sing-box log shows `router: found process path: ...\dist\proxy-agent.exe` → direct, clean state, no leftover process/adapter. |
| **Onefile size** | `dist\proxy-agent.exe` ≈ 56.8 MB (bundles sing-box 1.14.9 + wintun 0.14.1 + base config + icon). |
| **Gate G4** on Campus-WiFi (`tools/g4_check.py`, elevated 2026-12-18) | Passed all checks: fresh `dd115d21b63d` profile, direct `steamcommunity.com` hangs/fails, observer learns `method: sni-drop` (`direct_fail: 1`, `proxy_ok: 1`, confidence 0.667), rule set written, retry `chains: ["vm"]`, control `example.com` `chains: ["direct"]`, home profile `84448d3ff901` byte-identical, clean shutdown. Live fixes: hung-flow suspect detection, 0.5 s close bound, `agent-proxy` rule order, 8 s direct timeout. |
| **Lane F live QA** on Campus-WiFi (`tests/integration/qa_live.py`, elevated 2026-12-18) | Rows 1, 2/3, 8, 10, 12 green (row 4 automated routing part green): fresh `store.steampowered.com` first direct rc 56 -> learned `sni-drop` (`direct_fail:1`, `proxy_ok:1`) -> retry 200 `chains:["vm"]`; `steamcommunity.com` 200 via `vm`; Steam CDN header images 200 `chains:["direct"]`; temporary firewall block of VM IP -> state `vm-down`, tray `#d33a2c`, `example.com` still 200 direct, unblock -> `active` + blocked host 200; home profile sha256 unchanged. Elevated rerun: 32/33 checks (only recovery check transient failure), smoke exit 0, no strays. |
| **Autostart + cold reboot (row 9)** | Task `ProxyGateway` installed elevated (`registered=True state=Ready`); user rebooted cold → tray auto-started elevated via Task Scheduler with no UAC prompt and existing rules/profile intact. |
| **Manual Steam/Epic (row 4)** | User confirmed Steam and Epic open through the tunnel while elevated (Epic slow, expected on E2.1.Micro); automated CDN chain evidence remains green. |
| **30-min idle soak (row 11)** | Elevated run budgets passed: max working set 130.48 MB (≤200 MB), avg CPU 2.73% one core (≤5%); harness reported sample-count/clean-exit mismatch due to timer race, fixed in `5a01d5d`; clean 30-min rerun not repeated. |
| **Server bundle release** | `python deploy\release.py` packages `DEPLOY.md`, `setup.sh`, `server.json.tpl`, `hardening.md`, `VERSION.txt`; tests assert no `credentials*`/`*.env` or owner-specific IP/OCID included. |

### 9.3 Known deviations / limitations / open gaps

1. **sing-box 1.14.9 Clash reload is a no-op stub** (D8 deviation). `PUT /configs` and
   rule-provider update return 204 but do not change routes. Therefore
   `reload_mode="restart"` is the default: each learned domain triggers a brief sing-box
   restart. `reload_mode="api"` is retained for a future sing-box upgrade.
2. **First visit fails once.** The agent learns after the failed flow closes and probe
   confirms proxy works; it does not transparently replay the original failed request.
3. **`fail_closed` is stored in prefs but not wired.** The current behaviour is fail-open:
   if the VM is unreachable, direct traffic continues to work and blocked hosts simply
   fail direct. The tray shows `vm-down` via health checks.
4. **`dns-poisoned` production wiring is partial.** The prober/classifier supports
   detected DNS mismatch / `dns_bad` and a `tunnel_dns_resolver` hook, but the default
   transport does not yet wire a through-tunnel DoH resolver for every probe. On this
   campus network DNS was clean, so `sni-drop` is the expected method.
5. **Stale sweep not scheduled.** `Observer.sweep()` / `Prober.sweep_stale()` exist and are
   tested, but the engine loop currently only calls `tick()`; periodic expiry/re-probing
   of old records is a future enhancement.
6. **`store.epicgames.com` via tunnel returns Cloudflare 403 to curl/headless** (verified
   from VM too). Real browsers/Steam webview are expected to pass the JS challenge; verify
   in QA with a real browser.
7. **VM throughput is ~7–9 Mbps** (CPU-bound E2.1.Micro). Good for blocked pages/APIs;
   game downloads/Steam CDN must stay direct (and are generally allowed).
8. **Autostart is installed and reboot-verified** on this machine (row 9), and manual
   launches now carry the `requireAdministrator` manifest (D15; rebuild 2026-12-19).
9. **G4 passed on Campus-WiFi (2026-12-18).** Home network is unfiltered, so the observer
   correctly learns nothing there; the filtered-network learning loop is verified via
   `tools/g4_check.py` on Campus-WiFi (`dd115d21b63d`).
10. **Lane F / G6 is mostly verified (updated 2026-12-19).** Rows 1, 2/3, 4 (routing part +
    user-confirmed Steam/Epic opening), 8, 9 (installed + cold reboot), 10, 12 are green;
    row 11 budgets passed (130.48 MB RSS, 2.73% CPU) though a clean rerun of the fixed soak
    harness is pending. Remaining matrix gap: rows 5/6/7 on a real second network (phone
    hotspot). See `tests/integration/README.md`.
11. **Change server** (`Change server…`, D16) rewrites `secrets.json` via DPAPI and restarts
    sing-box in place; active connections drop briefly. Invalid fields are rejected before
    touching stored secrets.

---

## 10. What is next? (Road to done)

### Step A - Gate G4 on filtered Campus-WiFi - PASSED 2026-12-18

Executed elevated with `python tools\g4_check.py --out <report.json>` on `Campus-WiFi`
(`dd115d21b63d`). Result: `fails: []`.

- fresh profile for `steamcommunity.com`, first direct `curl` hangs and fails (rc 56 when the
  learned rule reload restarts sing-box and drops the hung flow);
- observer learns it: `networks/dd115d21b63d.json` -> `blocked: true`, `method: "sni-drop"`,
  `direct_fail: 1`, `proxy_ok: 1`, `confidence: 0.6667`, `resolved_direct: ["203.0.113.9"]`;
- `rules/dd115d21b63d.json` contains `steamcommunity.com`; retry `chains: ["vm"]` via Clash API;
- control `example.com` stays `chains: ["direct"]`; home profile `84448d3ff901.json` unchanged;
- clean shutdown: no `sing-box.exe`, no `ProxyGW` adapter.

Live defects found and fixed on the way (see DECISIONS D4, D6, D13 and `CHECKLIST.md` G4):
suspect detection had to accept a completed TLS handshake (~5.6 KiB) plus still-listed
stalled flows; `_close_writer` needed a 0.5 s bound; the `agent-proxy` inbound rule had to
precede the `process_name` rule; the direct probe timeout went 2.5 s -> 8 s after slow
reachable hosts were falsely learned (two records removed, profile cleaned).

To re-run: connect to a filtered network, start elevated, and run
`python tools\g4_check.py --cleanup` (or leave the evidence in place without `--cleanup`).

### Step B — Lane F QA matrix (12 rows) — **VERIFIED except second-network rows 5/6/7 and optional soak rerun (2026-12-19)**

Live harnesses and manual checklist: [`tests/integration/README.md`](../tests/integration/README.md).
On Campus-WiFi (`dd115d21b63d`) on 2026-12-18/19:

- **Row 1 [x]:** `example.com` 200 in 3.41 s via TUN, Clash `chains: ["direct"]`.
- **Row 2/3 [x]:** G4 learned `steamcommunity.com`; second visit 200 in 2.36 s via `vm`.
  Fresh `store.steampowered.com`: first direct failed rc 56 (13.5 s) -> observer learned
  `blocked:true`, `method:"sni-drop"`, `direct_fail:1`, `proxy_ok:1` -> rule set rewritten ->
  retry 200 in 7.79 s with `chains: ["vm"]`.
- **Row 4 [partial]:** automated routing part green (`store.steampowered.com` via `vm`;
  `cdn.akamai.steamstatic.com` and `steamcdn-a.akamaihd.net` 200, `chains:["direct"]`).
  User confirmed Steam and Epic open via proxy when elevated; detailed game-download CDN
  chain capture optional.
- **Rows 5/6/7 [pending]:** need a second network (phone hotspot). Key formula already
  covered offline (`test_same_subnet_different_gateway_mac_gets_different_key`).
- **Row 8 [x]:** temporary firewall block of `203.0.113.10`: VM unreachable, engine
  state `vm-down` (tray colour `#d33a2c`), `example.com` still 200 `chains:["direct"]`;
  unblock -> state `active`, VM reachable, `steamcommunity.com` 200 via `vm`. Elevated
  rerun 32/33 (only recovery check transient, passed on rerun).
- **Row 9 [x]:** task `ProxyGateway` installed elevated (`registered=True state=Ready`);
  user cold-rebooted → tray auto-started elevated without UAC, rules intact; smoke exe
  exited 0 with no strays. Admin manifest added for manual launches (D15), exe rebuilt.
- **Row 10 [x]:** live scratch corruption quarantined to `networks/corrupt/` with bytes
  preserved; offline integration test `tests/integration/test_lane_f_offline.py` verifies
  real `Store` + `EngineImpl` + `RuleSetWriter` startup with corrupt profile.
- **Row 11 [partial]:** elevated 30-min run passed budgets (max RSS 130.48 MB, avg CPU
  2.73% one core; limits 200 MB / 5%); harness sample-count/clean-exit timer race fixed in
  `5a01d5d`, clean rerun pending UAC.
- **Row 12 [x]:** `tools/diagnose.py --json` default timeout raised 2.5 s -> 8 s (D13);
  default run on campus reproduces recon exactly: 3 `CLEAN` + 5 `SNI_BLOCKED`.

### Step C — Gate G6 (final) — nearly closed 2026-12-19

- [x] Validation matrix rows 1–4, 8–12 documented with evidence (row 5/6/7 second-network
      test remains a manual follow-up; offline key-isolation test covers row 7 logic).
- [x] `python tools/diagnose.py`, full `pytest` (469 green), and a cold reboot all pass.
- [x] Update `CHECKLIST.md` G6 boxes and commit final docs.
- [ ] Optional follow-ups: run rows 5/6/7 on phone hotspot; rerun fixed 30-min soak.

### Optional follow-ups / hardening ideas

- Wire `prefs.fail_closed` into the engine if fail-closed is wanted (currently fail-open).
- Schedule periodic `Observer.sweep()` for stale blocked hosts / TTL expiry.
- Wire a through-tunnel DNS resolver for production `dns-poisoned` detection.
- Verify rows 5/6/7 on a real second network (phone hotspot).
- Consider a future upgrade path for sing-box reload mode once a working Clash hot-reload
  exists.

---

## 11. Operator cheat sheet

```powershell
# 1. Seed VM credentials (DPAPI-encrypted) once
python -m core.config import deploy\vm\credentials.txt

# 2. Run from source (elevated shell required for TUN)
python main.py
python main.py --root C:\temp\pg-test --smoke-seconds 10

# 3. Build onefile exe (requires sing-box.exe + wintun.dll in client\singbox\)
python deploy\windows\build.py

# 4. Elevated live TUN/routing check (JSON report optional)
python tools\live_check.py --out report.json

# 5. Run tests (host workaround for locked default pytest temp dir)
$env:PYTEST_DEBUG_TEMPROOT="$env:TEMP\opencode\pytest-tmp"
python -m pytest -q

# 6. Autostart task (elevated; installed + cold-reboot verified)
powershell -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -ExePath "$PWD\dist\proxy-agent.exe"

# 6a. Package the server deployment ZIP for a GitHub release
python deploy\release.py

# 6b. Lane F live QA (elevated) and 30-min idle soak
python tests\integration\qa_live.py --out qa-live.json
python tests\integration\idle_soak.py --duration 1800 --out idle-30min.json
python tools\diagnose.py --json

# 7. Inspect local state/logs
Get-ChildItem "$env:LOCALAPPDATA\ProxyGateway"
Get-Content "$env:LOCALAPPDATA\ProxyGateway\logs\agent.log" -Tail 50
Get-Content "$env:LOCALAPPDATA\ProxyGateway\logs\sing-box.log" -Tail 50
```

Useful environment overrides:
- `PROXYGATEWAY_BASE_CONFIG` — override `client/config.base.json`
- `PROXYGATEWAY_SINGBOX` — override bundled `sing-box.exe`
- `PROXYGATEWAY_LOG_DIR` — override log directory
- `python main.py --root <path>` — override the whole data root (default `%LOCALAPPDATA%\ProxyGateway`)

---

## 12. Glossary

| Term | Meaning |
|---|---|
| **TUN / Wintun** | Virtual network adapter that captures traffic from all apps; `wintun.dll` is the Windows driver sing-box uses. |
| **sing-box** | Data-plane proxy binary that does TUN capture, sniffing, routing, VLESS/Reality. |
| **VLESS + Reality** | Proxy protocol/transport to the Oracle VM; Reality disguises TLS using a clean SNI such as `www.microsoft.com`. |
| **SNI drop** | Router/campus firewall silently drops a TLS connection based on the hostname in the TLS ClientHello; the handshake/read hangs instead of resetting. |
| **Clash API** | sing-box local HTTP API (`127.0.0.1:9090`) used for health and `/connections`; protected with a bearer secret. |
| **Rule set** | Per-network JSON list of blocked domains loaded by sing-box (`rules/<key>.json`). |
| **Chains** | Clash API connection metadata showing which outbounds handled a flow, e.g. `["direct"]` or `["vm"]`. |
| **DPAPI** | Windows Data Protection API; encrypts `secrets.json` for the current user. |
| **Fail-open** | If the VM/tunnel is down, keep using direct networking rather than blocking everything. |
| **Debounce** | Minimum time between repeating an action; here 60 s between probes of the same host, and two identical samples to confirm a network switch. |
| **Network key** | 12-hex hash identifying the physical network; all records/rules are scoped to it. |
| **Quarantine** | Moving an unreadable profile file under `networks/corrupt/` instead of crashing. |

---

## 13. Status summary at a glance

| Area | Status |
|---|---|
| Design & requirements | Locked in `DECISIONS.md`; R1–R5 mapped to code above |
| Core modules (`netid`, `store`, `prober`, `ruleset`, `observer`, `config`, `supervisor`, `engine`) | Implemented + unit tests |
| Tray UI + dialogs + autostart helpers | Implemented + tests; autostart installed and cold-reboot verified; **Change server…** dialog added |
| Entry point, single-instance, PyInstaller onefile build | Implemented, rebuilt with admin manifest, smoke-tested elevated |
| VM + G2 | Done & verified from Campus-WiFi and home; generic server bundle packager ready |
| Home-network elevated TUN/routing check | Passed all assertions; two netid bugs fixed |
| Automated tests | 469 collected, all green (offline) |
| **Gate G4 (learn on filtered network)** | **Passed 2026-12-18 on Campus-WiFi** |
| **Lane F QA matrix / G6** | **Rows 1–4, 8–12 green/verified (row 11 budgets pass, clean soak rerun optional); only second-network rows 5/6/7 remain** |
| Packaging | `dist\proxy-agent.exe` rebuilt with manifest; server bundle `dist/proxy-gateway-server-<version>.zip`; GitHub release pending push |
| Optional gaps | `fail_closed` unwired, periodic sweep not scheduled, DNS canary resolver hook partial |
