# Lane F — live QA matrix

The pytest suite under `tests/` stays **offline**: every test uses in-memory
fakes or temp directories and never touches the real network. The scripts in
this folder are deliberately not named `test_*.py` so pytest never collects
them; run them manually on the target machine.

| Script | Row(s) | Needs |
|---|---|---|
| `qa_live.py` | 1, 2/3, 4 (automated routing part), 8, 10 | elevated PowerShell (UAC), Campus-WiFi |
| `idle_soak.py` | 11 (30 min idle, memory/CPU, clean exit) | elevated PowerShell (UAC), `dist\proxy-agent.exe` |
| `tools\diagnose.py` | 12 (recon verdict reproduction) | ordinary PowerShell, Campus-WiFi |
| `tools\g4_check.py` | fresh-learning gate evidence (row 2/3) | elevated PowerShell, Campus-WiFi, fresh profile host |
| `tools\live_check.py` | home-network TUN/proxy/force/never/clean-shutdown check | elevated PowerShell, any network |

Manual rows that cannot be fully automated:

- **Row 4 (login/download):** log into the real Steam client, browse the store,
  start a small game download/update and confirm `steamcdn-*` /
  `cdn.akamai.steamstatic.com` connections show `chains: ["direct"]` in Clash
  while the store/community pages load; also open `store.epicgames.com` in a
  real browser (Cloudflare challenge passes, 403 to curl is expected).
- **Row 5/6:** connect a phone hotspot → verify a separate
  `networks/<new-key>.json` is created; reconnect Campus-WiFi → existing
  `dd115d21b63d` profile/rules are used immediately.
- **Row 7:** two networks sharing a subnet with different gateway MACs must
  produce different keys (offline unit test already covers the key formula:
  `tests/test_netid.py::test_same_subnet_different_gateway_mac_gets_different_key`).
  Verify with a real second network if available.
- **Row 9:** install the logon task once elevated, reboot cold, confirm the
  tray starts without a UAC prompt and the learned rules are intact.
- **Row 12:** `python tools\diagnose.py --json` on Campus-WiFi must show 3
  `CLEAN` controls and 5 `SNI_BLOCKED` seed hosts (default probe timeout 8 s,
  matching DECISIONS D13).

## Commands

```powershell
# Rows 1-4 (automated), 8, 10 and clean shutdown
python tests\integration\qa_live.py --out $env:TEMP\opencode\qa\live_report.json

# Row 11 (default 30 min; use a shorter duration only for a smoke of the harness)
python tests\integration\idle_soak.py --duration 1800 --out $env:TEMP\opencode\qa\idle_report.json

# Row 12
python tools\diagnose.py --json

# Row 9 autostart (once, elevated)
powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -ExePath "$PWD\dist\proxy-agent.exe"

# Packaged-app smoke run (GUI exe: PowerShell does NOT wait for it, so use
# Start-Process -Wait or it will overlap the next check and fight over the TUN)
$p = Start-Process -FilePath .\dist\proxy-agent.exe -ArgumentList '--smoke-seconds','18' -PassThru -Wait
"smoke exit code: $($p.ExitCode)"
```

> **GUI executables:** `proxy-agent.exe` is built with the Windows subsystem, so
> running `.\dist\proxy-agent.exe --smoke-seconds 18` returns to the prompt
> immediately. Always use `Start-Process -Wait` (as above) before starting
> another check; two agents at once contend for the `ProxyGW` adapter and one
> sing-box exits with code 1.

`qa_live.py` row 8 adds a temporary Windows Firewall outbound block for the VM
IP (`ProxyGateway-QA-VMBlock`), checks the engine enters `vm-down` and that
unblocked sites remain `direct`, then always removes the rule in a `finally`
block. Row 10 runs in a scratch root and copies DPAPI secrets only for the
duration of that check; the scratch directory is deleted afterwards.

## Evidence log

See `CHECKLIST.md` Gate G6 / Lane F for dated results captured on Campus-WiFi
(`dd115d21b63d`, `10.20.0.0/22`, gateway MAC `02:aa:bb:cc:dd:01`) and the
home network (`84448d3ff901`).
