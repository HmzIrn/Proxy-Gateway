# Client data plane (Lane B)

## `config.base.json`

Human-reviewable sing-box 1.14.9 client template. `core/config.py` deep-copies it and
substitutes `{{PLACEHOLDER}}` tokens structurally, producing
`%LOCALAPPDATA%\ProxyGateway\sing-box-runtime.json` (contains secrets; never log it).

Rule order (`route.rules`):

1. `{"action": "sniff"}` — replaces the legacy inbound `sniff`/`sniff_override_destination`
   fields, which sing-box removed in 1.13 (verified: `sing-box check` rejects them on 1.14.9).
   `override_destination` defaults to `false`, preserving the old `sniff_override_destination: false`.
2. `process_name: ["proxy-agent.exe", "python.exe"] -> direct` (agent never enters the tunnel)
3. `inbound: ["agent-proxy"] (127.0.0.1:1081) -> vm` (prober's proxy-side probes)
4. `rule_set: ["blocked"]` (`rules/<network-key>.json`) `-> vm`
5. `ip_is_private: true -> direct`
6. `protocol: "dns" -> direct`
7. `final: "direct"`

Validated with `client/singbox/sing-box.exe check -c <rendered runtime config>` (exit 0),
including against a config rendered with the real DPAPI-protected secrets.

## Bundled binary (gitignored via `client/singbox/`)

- File: `client/singbox/sing-box.exe` (Windows amd64), version **1.14.9**
- Download: <https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip>
- SHA-256 (`sing-box.exe`): `3b05bed4dcbfcaf2cea3de786486d8bcc0354582b104a31db67c3a7c27ff9b2c`
- `wintun.dll` (amd64, version 0.14.1, from <https://www.wintun.net/builds/wintun-0.14.1.zip>)
  placed next to `sing-box.exe` in `client/singbox/` (gitignored);
  SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`.

## Verified sing-box 1.14.9 reload behaviour (deviation from DECISIONS D8)

Tested against the real 1.14.9 Windows binary with a local `rule_set` file, a `mixed` inbound,
a fake SOCKS outbound tagged `vm`, and the Clash API enabled:

- Rewriting `rules/<key>.json` and calling `PUT /configs?force=true` with `{"path": ...}`
  returns `204 No Content` but has **no effect** — routes stay on the old rule set.
- Rewriting the runtime config (`final: "vm"` control) and calling `PUT` has no effect either.
- Source check at tag `v1.14.9`: `experimental/clashapi/configs.go` `updateConfigs` is a stub
  (`render.NoContent(w, r)` only); `experimental/clashapi/ruleprovider.go` `updateRuleProvider`
  is likewise a commented-out stub. There is no Clash hot-reload path in this release.

Consequence: `SingBoxSupervisor.reload()` defaults to `reload_mode="restart"` — it re-renders
the runtime config and restarts sing-box in place (brief connection drop per newly learned
domain; everything else stays on direct). `reload_mode="api"` still issues the documented
`PUT /configs?force=true` request and falls back to restart on non-2xx/transport errors, kept
for forward compatibility. `GET /connections` with `Authorization: Bearer <clash secret>` was
verified against the real binary and its `metadata.host` / `processPath` / RFC3339 `start`
fields drive `SingBoxSupervisor.connections()`.
