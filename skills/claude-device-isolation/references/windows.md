# Windows Runbook: Trace Cleanup, Launchers & Windows Defender Firewall

## Phase 1: Trace Cleanup & Legacy Wrapper Retirement

1. **Stop running Claude / old custom browser processes** before deleting files.
2. **Windows Credential Manager** (equivalent of macOS Keychain):
   - Inspect and delete any `Claude` / `Anthropic` generic credentials via `cmdkey /list` and `cmdkey /delete:<target>`.
3. **Official Claude Desktop & CLI Traces**:
   - `%APPDATA%\Claude`
   - `%LOCALAPPDATA%\AnthropicClaude`
   - `%LOCALAPPDATA%\Claude`
   - `%LOCALAPPDATA%\Packages\Claude_*` (if MSIX/Store installed — clean LocalState/LocalCache or uninstall/reinstall cleanly)
   - `%USERPROFILE%\.claude`, `%USERPROFILE%\.claude.json`, `%USERPROFILE%\.claude.json.backup`
   - `%TEMP%\claude*`
4. **Regular Browsers (Chrome / Edge / Firefox)**:
   - Quit browser first, then clear ONLY `claude.ai`, `claude.com`, `anthropic.com` cookies, site data (`Local Storage`, `IndexedDB`, `Service Workers`), and history — or use browser Site Data UI (`chrome://settings/content/all?searchSubpage=claude`, `edge://settings/siteData`).
5. **Retire Legacy Custom-Build Wrappers**:
   - Remove legacy custom-copied browser executables, old custom gate services/ports (e.g., `17989`), and old firewall rules targeting obsolete paths.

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
   - Write `C:\ProgramData\ClaudeCode\managed-settings.json` (admin write, users read):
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

### Critical MSIX Pitfall for Official Claude Desktop
If Claude Desktop is installed as an MSIX/Store package (`C:\Program Files\WindowsApps\Claude_<version>...`), **never bind firewall rules by `-Program <path>`**, because every auto-update changes the `<version>` folder and silently breaks path-based rules.
- Instead, resolve its Package SID (`(Get-AppxPackage *Claude*).PackageFamilyName` → convert to SID via `NetworkIsolationEnumAppContainers` or `netsh` / `ConvertTo-PackageSid` / `Get-NetFirewallRule` / `New-NetFirewallRule -Package <SID>`), and bind all 3 carve-out Block rules to `-Package <SID>`!
- Use [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1) (run as Administrator) to automate both Chrome Beta + Claude Desktop (auto-detecting MSIX vs Win32) and run the 3-way verification.
