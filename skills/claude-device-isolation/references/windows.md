# Windows Runbook: Trace Cleanup, Launchers & Windows Defender Firewall

## Phase 1: From-Scratch Clean-Slate Trace Wipe (For a New Account After Ban / Account Switch)

Goal: eliminate **every** local credential, Org/Account UUID, `userID`, `anthropic-device-id`, cookie, LocalStorage/IndexedDB, MSIX virtualized state, and IDE extension token from the previous account **before** the new account ever logs in—without breaking unrelated websites or user work backups.

### Step 1: Stop Running Processes First
```powershell
Get-Process -Name "Claude*","claude*","chrome*" -ErrorAction SilentlyContinue | Stop-Process -Force
```

### Step 2: Sign Out & Uninstall Old Desktop / CLI / Legacy Wrappers
```powershell
claude auth logout 2>$null
claude uninstall 2>$null
npm uninstall -g @anthropic-ai/claude-code 2>$null
# If official Claude Desktop was installed via MSIX (ensures virtualized LocalState & Registry.dat are wiped cleanly):
Get-AppxPackage -Name "*Claude*" | Remove-AppxPackage
```
*(Also remove any legacy custom-copied browser executables, old custom gate services/scheduled tasks, and obsolete firewall rules—while keeping user personal work backups intact.)*

### Step 3: Purge Windows Credential Manager
```powershell
cmdkey /list | Select-String -Pattern "claude|anthropic" -Context 0,1
# Delete every matching Target shown above:
# cmdkey /delete:<TargetName>
```

### Step 4: Wipe Official App Data, CLI State & Temp Files
```powershell
@(
  "$env:APPDATA\Claude",
  "$env:LOCALAPPDATA\AnthropicClaude",
  "$env:LOCALAPPDATA\Claude",
  "$env:USERPROFILE\.claude",
  "$env:USERPROFILE\.claude.json",
  "$env:USERPROFILE\.claude.json.backup"
) | ForEach-Object { if (Test-Path $_) { Remove-Item -Recurse -Force $_ } }

Get-ChildItem "$env:LOCALAPPDATA\Packages\Claude_*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
Get-ChildItem "$env:TEMP\claude*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
```

### Step 5: Reset Dedicated Browser Profile & Clean Regular Browsers
1. **Dedicated Claude Browser Profile**: Nuke `%LOCALAPPDATA%\ClaudeBrowserProfile` (and any legacy custom browser profile) completely, then recreate with clean pre-seeded `Preferences`.
2. **Regular Browsers (Chrome / Edge / Firefox)** (fully quit first, preserves other sites):
   - Clear ONLY `claude.ai`, `claude.com`, `anthropic.com` Cookies, `Local Storage`, `IndexedDB`, `Service Workers`, `Reporting and NEL`, `Preferences` site settings, and `History` (or use browser Site Data UI: `chrome://settings/content/all?searchSubpage=claude`, `chrome://settings/content/all?searchSubpage=anthropic`, `edge://settings/siteData`), and remove any old Claude extension (`fcoeoabgfenejglbffodgkkbkcdhcgfn`).

### Step 6: Check IDE Extensions & Post-Wipe Gate
- Check VS Code / Cursor / Windsurf (`%USERPROFILE%\.vscode\extensions`, `%APPDATA%\Code\User\globalStorage`) and JetBrains IDEs for old Claude extension tokens.
- Verify **0 remaining traces** across `cmdkey /list`, `%APPDATA%`/`%LOCALAPPDATA%`, `%USERPROFILE%\.claude*`, and browsers **before** reinstalling official Claude Desktop and logging in with a new account on a clean exit IP.

## Phase 2: Dedicated Browser, Official Desktop & CLI Config

1. **Install Official Auto-Updating `Google Chrome Beta`**:
   - Via winget: `winget install --id Google.Chrome.Beta -e`
   - Standard path: `C:\Program Files\Google\Chrome Beta\Application\chrome.exe` (completely separate install path, registry keys, and DPAPI/App-Bound cookie encryption from regular Chrome).
2. **Pre-seed Clean Isolated Profile**:
   - `%LOCALAPPDATA%\ClaudeBrowserProfile\Default\Preferences` with:
     - `"dns_over_https": {"mode": "off"}`
     - `"net": {"network_prediction_options": 2}`
     - `"webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}`
     - `"signin": {"allowed": false}`
3. **Fail-Closed Browser Launcher** (PowerShell / silent `.vbs` or shortcut):
   - Test TCP `127.0.0.1:<PROXY_PORT>` first (via `System.Net.Sockets.TcpClient`, timeout 1000ms); show MessageBox and refuse to launch if proxy is down.
   - Launch `C:\Program Files\Google\Chrome Beta\Application\chrome.exe` with:
     ```text
     --user-data-dir="%LOCALAPPDATA%\ClaudeBrowserProfile"
     --proxy-server="http://127.0.0.1:17990"
     --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"
     --disable-quic
     --force-webrtc-ip-handling-policy=disable_non_proxied_udp
     --no-first-run
     --no-default-browser-check
     https://claude.ai/
     ```
4. **Official Claude Desktop + Fail-Closed Launcher**:
   - Install official Claude Desktop normally.
   - Detect whether it is **MSIX** (`Get-AppxPackage *Claude*`) or **Win32/Squirrel** (`%LOCALAPPDATA%\AnthropicClaude\claude.exe`).
   - Launch with `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY=http://127.0.0.1:<PROXY_PORT>`, `NO_PROXY=127.0.0.1,localhost`, `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`, and flags:
     `--proxy-server="http://127.0.0.1:17990" --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp`
     *(Do NOT pass `--host-resolver-rules` — modern Claude Desktop rejects it and exits with code 1.)*
5. **Claude Code CLI System-Level Config**:
   - **Official current Windows path**: **`C:\Program Files\ClaudeCode\managed-settings.json`** (drop-in fragments also supported under `C:\Program Files\ClaudeCode\managed-settings.d\*.json`).
   - *(Warning: `C:\ProgramData\ClaudeCode\managed-settings.json` is **deprecated and ignored** by current Claude Code — do NOT write there; warn and remove it if left over from old setups.)*
   - Back up any existing `managed-settings.json` first and **merge** only the proxy keys (do not wipe unrelated enterprise policies):
     ```json
     {
       "env": {
         "HTTP_PROXY": "http://127.0.0.1:17990",
         "HTTPS_PROXY": "http://127.0.0.1:17990",
         "ALL_PROXY": "http://127.0.0.1:17990",
         "http_proxy": "http://127.0.0.1:17990",
         "https_proxy": "http://127.0.0.1:17990",
         "all_proxy": "http://127.0.0.1:17990",
         "NO_PROXY": "127.0.0.1,localhost",
         "no_proxy": "127.0.0.1,localhost",
         "CLAUDE_CODE_PROXY_RESOLVES_HOSTS": "1"
       },
       "disableDeepLinkRegistration": true
     }
     ```
   - After writing, run `/status` inside Claude Code CLI to verify that the managed policy source and proxy settings are actually loaded.

## Phase 3: Windows Defender Firewall (WFP) Carve-Out Locking

### Critical Mechanism: `Block` Always Overrides `Allow`
Unlike macOS PF/Vallum, Windows Defender Firewall allows unmatched outbound traffic by default, and **any matching `Block` rule overrides any `Allow` rule**. Therefore, use **3 carve-out `Block` rules** per app (leaving ONLY `TCP 127.0.0.1:<PROXY_PORT>` unblocked):

1. **Block all non-`127.0.0.1` IPv4 & all IPv6 (any protocol/port)**:
   - `-RemoteAddress @("0.0.0.0-127.0.0.0", "127.0.0.2-255.255.255.255", "::/0")`
   - Blocks all public/LAN IPv4, all IPv6, UDP 53 (DNS), UDP 443 (QUIC), WebRTC, DoH.
2. **Block `127.0.0.1` TCP on all ports EXCEPT `<PROXY_PORT>`**:
   - `-Protocol TCP -RemoteAddress "127.0.0.1" -RemotePort @("1-17989", "17991-65535")`
   - Even blocks accidental fallback to general Clash port `127.0.0.1:7897`!
3. **Block `127.0.0.1` UDP on all ports**:
   - `-Protocol UDP -RemoteAddress "127.0.0.1"`

### Coverage Boundaries & Safety Guarantees
- **MSIX Claude Desktop**: Never bind by versioned `C:\Program Files\WindowsApps\Claude_<version>...` paths (auto-updates break path rules). Resolve `PackageFamilyName` → Package SID via `DeriveAppContainerSidFromAppContainerName` and bind with `New-NetFirewallRule -Package <SID>`.
- **Standalone Claude Code CLI**: [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1) also auto-discovers native `claude.exe` (`%USERPROFILE%\.local\bin\claude.exe`, `%LOCALAPPDATA%\Programs\claude\claude.exe`, `Get-Command claude`, plus `-ExtraExePaths`) and applies the same 3 carve-out rules.
- **Explicit boundary (Node CLI, MCP child processes & IDE hosts)**: Do **not** blindly block global `node.exe` or IDE binaries unless dedicated to Claude, as that breaks unrelated tools. Audit MCP servers, IDE extensions, and spawned background tools separately.
- **Zero-gap updates & fixed rule group**: The script uses a **fixed rule group (`ClaudeIsolation`)**, validates all targets before touching rules, stages new rules first (rolling back on error), and prunes old/legacy `ClaudeIsolation-*` rules only after staging succeeds.

### Mandatory Verification (Browser + Desktop + CLI)
1. Run [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1) (as Administrator) — verifies unblocked `curl.exe` control reachability first, then prints explicit `PASS` / `FAIL` / `UNVERIFIED` verdicts for allowed port (`17990`), blocked loopback port (`7897`), and blocked direct public outbound (`apple.com/robots.txt`).
2. **Claude Desktop & CLI live verification**:
   - Run `claude` → `/status` to confirm `C:\Program Files\ClaudeCode\managed-settings.json` is loaded.
   - Verify Desktop and CLI work when `127.0.0.1:<PROXY_PORT>` is UP, and **fail closed** (no direct fallback) when the dedicated proxy listener is temporarily stopped or switched to `REJECT`.
   - Remember that `Get-NetTCPConnection` is a point-in-time TCP snapshot and does not observe DNS, UDP, or short-lived flows.
