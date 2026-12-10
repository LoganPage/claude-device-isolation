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

### Step 4: Back Up Personal Configs, Then Wipe Official App Data, CLI State, Env Vars & Temp Files
Before deleting `$env:USERPROFILE\.claude`, back up any user-authored `CLAUDE.md`, custom `skills/`, or MCP definitions outside `.claude` (inspect before restoring so no old tokens/UUIDs carry over; never touch project repositories):
```powershell
$bk = "$env:USERPROFILE\Desktop\claude-config-backup"
New-Item -ItemType Directory -Force -Path $bk | Out-Null
foreach ($item in @("CLAUDE.md", "skills", "agents", "commands")) {
  $src = Join-Path "$env:USERPROFILE\.claude" $item
  if (Test-Path $src) { Copy-Item -Recurse -Force $src $bk }
}

@(
  "$env:APPDATA\Claude",
  "$env:LOCALAPPDATA\AnthropicClaude",
  "$env:LOCALAPPDATA\Claude",
  "$env:LOCALAPPDATA\Claude-updater",
  "$env:USERPROFILE\.claude",
  "$env:USERPROFILE\.claude.json",
  "$env:USERPROFILE\.claude.json.backup",
  "$env:USERPROFILE\.config\claude-code"
) | ForEach-Object { if (Test-Path $_) { Remove-Item -Recurse -Force $_ } }

Get-ChildItem "$env:LOCALAPPDATA\Packages\Claude_*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
Get-ChildItem "$env:TEMP\claude*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force

# Audit residual User/Machine/Process env vars (remove stale keys/tokens, keep intentional managed proxy settings)
Get-ChildItem Env: | Where-Object Name -match '^(ANTHROPIC|CLAUDE)_'
```

### Step 5: Reset Dedicated Browser Profile & Clean Regular Browsers
1. **Dedicated Claude Browser Profile**: Nuke `%LOCALAPPDATA%\ClaudeBrowserProfile` (and any legacy custom browser profile) completely, then recreate with clean pre-seeded `Preferences`.
2. **Regular Browsers (Chrome / Edge / Firefox)** (fully quit first, preserves other sites):
   - Clear ONLY `claude.ai`, `claude.com`, `anthropic.com` (and `stripe.com` if web Stripe checkout was previously used on the banned account) Cookies, `Local Storage`, `IndexedDB`, `Service Workers`, `Reporting and NEL`, `Preferences` site settings, and `History` (or use browser Site Data UI: `chrome://settings/content/all?searchSubpage=claude`, `chrome://settings/content/all?searchSubpage=anthropic`, `chrome://settings/content/all?searchSubpage=stripe`, `edge://settings/siteData`), and remove any old Claude extension (`fcoeoabgfenejglbffodgkkbkcdhcgfn`).

### Step 6: Check IDE Extensions & Post-Wipe Gate
- Check VS Code / Cursor / Windsurf (`%USERPROFILE%\.vscode\extensions`, `%APPDATA%\Code\User\globalStorage`) and JetBrains IDEs for old Claude extension tokens.
- Verify **0 remaining traces** across `cmdkey /list`, `%APPDATA%`/`%LOCALAPPDATA%`, `%USERPROFILE%\.claude*`, and browsers **before** reinstalling official Claude Desktop and logging in with a new account on a clean exit IP.

## Threat Model & Scope (Windows)

- **Hard goal**: Anthropic must only ever see your **target-region exit IP**. Scope is every program and process **directly related to Claude**: Claude Desktop and its helper binaries, Claude Code (native CLI, Desktop-bundled builds, IDE-extension `claude.exe`) **including the child processes it spawns**, and the dedicated Claude browser (Chrome Beta).
- For every such process, a connection to Anthropic may only end in one of two ways: **exit via `127.0.0.1:<PROXY_PORT>` in the target region**, or **be blocked**. Third-party sites (npm, GitHub, PyPI...) seeing another region or your real IP is out of scope.
- Layers used on Windows (each one covers a gap the previous one leaves):

| Layer | Covers | Gap it leaves |
|---|---|---|
| Dedicated Mihomo listener `127.0.0.1:<PROXY_PORT>` → selector group (approved nodes + `REJECT`) | Everything Claude sends to that port, any domain | Only traffic that actually goes to that port |
| Defender carve-out rules (per binary) | Public IPv4/IPv6, QUIC, WebRTC, direct UDP from Claude binaries | **Not** loopback (Defender permits loopback at max weight) and **not** DNS (sent by `svchost`) |
| Custom persistent **WFP sublayer** (per binary) | Loopback TCP ≠ `<PROXY_PORT>` (e.g. daily `7897`), loopback UDP, all IPv6 | Binaries not yet bound (auto-updates) |
| **Watchdog** (SYSTEM task) + Clash `PROCESS-PATH-REGEX` fallback + system-proxy guard | Newly updated / launcher-bypassing Claude binaries | Child processes (bash, node, git, curl, MCP) are never path-bound |
| `REJECT` Claude domains on the shared rule port + **NRPT → Clash fake-ip DNS** | Child processes / any app: via system proxy → rejected; direct → fake IP, unreachable | Hard-coded Anthropic IPs or apps with their own DoH resolver (rare) |
| `managed-settings.json` env | Claude Code + children honoring proxy env go to `<PROXY_PORT>` | Tools ignoring proxy env (covered by the row above) |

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
3. **Fail-Closed Launchers** (PowerShell + silent `.vbs` + shortcut). Store them in **`C:\Program Files\ClaudeIsolation\`** (admin-only writable) and point the `.vbs` at a fixed path (no `%LOCALAPPDATA%` expansion), because the Desktop launcher elevates `windows_apply_firewall.ps1` — anything elevated must not live in a user-writable folder.
   1. **Port probe**: test TCP `127.0.0.1:<PROXY_PORT>` (`System.Net.Sockets.TcpClient`, 1000 ms); MessageBox + refuse to launch if down.
   2. **Exit-country check** (catches a group switched to `REJECT`, a dead node, or a listener that is up but routed wrong):
      ```powershell
      $trace = & "$env:SystemRoot\System32\curl.exe" -sS --max-time 8 -x "http://127.0.0.1:$ProxyPort" https://www.cloudflare.com/cdn-cgi/trace 2>$null | Out-String
      $m = [regex]::Match($trace, 'loc=([A-Z]{2})')
      if (-not $m.Success -or $m.Groups[1].Value -ne $ExpectCountry) { <# MessageBox; exit 1 #> }
      ```
      Use the full `curl.exe` path (no PATH hijack) and never log/display the `ip=` line.
   3. **Binding check (Desktop launcher)**: every current Desktop binary and every `%APPDATA%\Claude\claude-code\**\*.exe` must be in the `ClaudeIsolation` Defender group **and** in the state file written by `windows_apply_firewall.ps1` (`targets`, `port`). Otherwise run the Apply script elevated (`Start-Process -Verb RunAs -Wait`) and refuse to launch if it fails.
   4. **Browser launch**:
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
   - Install official Claude Desktop normally; detect **MSIX** (`Get-AppxPackage *Claude*`) or **Win32/Squirrel** (`%LOCALAPPDATA%\AnthropicClaude\`). For Squirrel, launch the **latest `app-<version>\claude.exe`** — the root `AnthropicClaude\claude.exe` is only a stub.
   - Launch with `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY=http://127.0.0.1:<PROXY_PORT>` (upper and lower case), `NO_PROXY=127.0.0.1,localhost`, `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`, and flags:
     `--proxy-server="http://127.0.0.1:17990" --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp`
     *(Do NOT pass `--host-resolver-rules` — modern Claude Desktop rejects it and exits with code 1. DNS is handled by Phase 4 instead.)*
   - **Launcher bypass paths**: "Restart to update", `claude://` deep links (the registry handler points at the versioned `app-<version>\claude.exe` and is re-registered by the app) and the app's own "open at login" all start Claude **without** the launcher. Turn off "open at login" in Claude settings (use the launcher in the Startup folder instead) and rely on Phase 5 for the rest.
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
   - **Windows PowerShell 5.1 merge pitfalls** (all handled by [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1)): `ConvertFrom-Json` throws on keys that differ only by case (`HTTP_PROXY` + `http_proxy`); `@{}` hashtables are case-insensitive, so writing `http_proxy` silently overwrites `HTTP_PROXY`; `Set-Content -Encoding UTF8` adds a BOM. Use `System.Web.Script.Serialization.JavaScriptSerializer` (case-sensitive) and write UTF-8 **without** BOM.
   - Install Claude Code only via the **official native installer** (`claude.exe`). An npm install runs as generic `node.exe`, which must not be firewall-locked globally.
   - After writing, run `/status` inside Claude Code CLI to verify that the managed policy source and proxy settings are actually loaded.

## Phase 3: Windows Defender Firewall + Persistent WFP Sublayer

Deploy with [../scripts/windows_apply_firewall.ps1](../scripts/windows_apply_firewall.ps1) (called by [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1)). Copy it to `C:\Program Files\ClaudeIsolation\` and run it from there (it writes `ClaudeIsolation-state.json` next to itself).

### Critical Mechanism 1: `Block` Always Overrides `Allow`
Windows Defender Firewall allows unmatched outbound traffic by default, and **any matching `Block` rule overrides any `Allow` rule**. Therefore use **3 carve-out `Block` rules** per binary, in the fixed group `ClaudeIsolation`:

1. **Block all non-`127.0.0.1` IPv4 & all IPv6 (any protocol/port)**: `-RemoteAddress @("0.0.0.0-127.0.0.0", "127.0.0.2-255.255.255.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")` — public/LAN IPv4, all IPv6, UDP 443 (QUIC), WebRTC, DoH and any DNS the **binary itself** sends.
2. **Block `127.0.0.1` TCP on all ports EXCEPT `<PROXY_PORT>`**: `-Protocol TCP -RemoteAddress "127.0.0.1" -RemotePort @("1-<PORT-1>", "<PORT+1>-65535")`
3. **Block `127.0.0.1` UDP on all ports**: `-Protocol UDP -RemoteAddress "127.0.0.1"`

### Critical Mechanism 2: Defender Cannot Block Loopback → Custom WFP Sublayer
Defender's own WFP sublayer (`FWPM_SUBLAYER_MPSSVC_WF`) carries a **maximum-weight PERMIT for loopback traffic**, so rules 2 and 3 above **never fire** on their own — a Claude binary could still reach `127.0.0.1:7897` (the daily rule-based port). The Apply script therefore adds a dedicated **persistent** WFP provider + sublayer (weight `0xFFFF`, no background service) with **4 filters per binary**, matched by `FWPM_CONDITION_ALE_APP_ID`:

| Layer | Conditions | Action |
|---|---|---|
| `ALE_AUTH_CONNECT_V4` | remote `127.0.0.1`, TCP, remote port `< PROXY_PORT` | Block |
| `ALE_AUTH_CONNECT_V4` | remote `127.0.0.1`, TCP, remote port `> PROXY_PORT` | Block |
| `ALE_AUTH_CONNECT_V4` | remote `127.0.0.1`, UDP | Block |
| `ALE_AUTH_CONNECT_V6` | (all) | Block |

**WFP implementation pitfalls (learned the hard way):**
- When enumerating your own filters for cleanup, `FWPM_FILTER_ENUM_TEMPLATE0.layerKey` **must** be a real layer. `Guid.Empty` makes `FwpmFilterCreateEnumHandle0` return `0x80320004` (`FWP_E_LAYER_NOT_FOUND`); code that silently `return`s on that error never deletes anything, and every re-run stacks another full copy of the filters. Enumerate `ALE_AUTH_CONNECT_V4` and `_V6` separately.
- Collect filter IDs first, destroy the enum handle, then `FwpmFilterDeleteById0`; treat anything other than `0` / `0x80320003` (`FILTER_NOT_FOUND`) as fatal.
- Check every `FwpmTransactionBegin0/Commit0` result. On removal accept only `0x80320007` (`SUBLAYER_NOT_FOUND`) / `0x80320005` (`PROVIDER_NOT_FOUND`); `0x8032000A` (`FWP_E_IN_USE`) means filters are still attached — never report "removed" in that case.
- Do the delete-old + add-new for WFP inside **one transaction**, so a failure leaves the previous filters in place. Stage Defender rules under a unique batch name first and prune older batches only after WFP committed.
- Expected steady state: WFP filter count = **4 × number of bound binaries**, no duplicates (checked by the verifier, `F04`).
- Anything else you add to the same provider (e.g. per-user filters) is wiped by the next Apply run, which the watchdog triggers automatically. Either rebuild it inside the same Apply transaction or use a separate provider.

### Binaries That Must Be Bound
- `C:\Program Files\Google\Chrome Beta\Application\chrome.exe`
- **Every** `*.exe` under `%LOCALAPPDATA%\AnthropicClaude\` except `squirrel.exe`: the root stub, `Update.exe`, **`app-<version>\claude.exe` (the process that actually connects)**, and `app-<version>\resources\` helpers (`chrome-native-host.exe`, `claude-ssh-askpass/broker/proxy.exe`, `github-mcp-server.exe`, ...). Binding only the root stub leaves the real app unrestricted.
- `%USERPROFILE%\.local\bin\claude.exe` (native Claude Code CLI)
- `%APPDATA%\Claude\claude-code\<version>\...\claude.exe` (Claude Code downloaded by Claude Desktop — new folder per version)
- `%USERPROFILE%\.vscode|.cursor|.windsurf\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe` (IDE extension — new folder per version)
- MSIX Claude Desktop: never bind versioned `C:\Program Files\WindowsApps\Claude_<version>...` paths; resolve `PackageFamilyName` → Package SID via `DeriveAppContainerSidFromAppContainerName` and use `New-NetFirewallRule -Package <SID>`.
- Do **not** lock global `node.exe`, shells or IDE hosts — that breaks unrelated tools. Child processes are handled by Phase 4.

## Phase 4: DNS Leak Prevention (NRPT → Clash fake-ip)

**Why the firewall does not stop DNS leaks on Windows**: applications resolve names through the DNS Client service (`Dnscache`, running in `svchost.exe`). The query leaves from `svchost`, not from `claude.exe`, so per-binary rules never see it. Claude Desktop cannot use `--host-resolver-rules`, its Electron main process / Node parts call `getaddrinfo`, and so do Claude Code child processes — without this phase, names like `claude.ai` / `api.anthropic.com` go in clear text to the router / ISP resolver.

Fix: send **only Claude namespaces** to a Clash DNS listener in **fake-ip** mode via the Name Resolution Policy Table. Nothing else on the machine is affected.

1. **Pre-check** that `127.0.0.1:53` can be bound. Internet Connection Sharing (`SharedAccess`, used by Mobile Hotspot / Hyper-V Default Switch) often holds `0.0.0.0:53`; binding the specific loopback address usually still works, but test first:
   ```powershell
   $u = New-Object System.Net.Sockets.UdpClient
   try { $u.Client.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse('127.0.0.1'),53)); 'UDP BIND OK' } catch { "UDP BIND FAIL: $($_.Exception.Message)" } finally { $u.Close() }
   ```
   If it fails, choose deliberately: stop ICS, skip this phase, or use Clash TUN + `dns-hijack` (affects all traffic).
2. **Clash Verge Global Merge** (`profiles\Merge.yaml`, deep-merged into the existing `dns:` section):
   ```yaml
   dns:
     listen: 127.0.0.1:53
     enhanced-mode: fake-ip
     fake-ip-range: 198.18.0.1/16
   ```
   Re-activate the profile, then confirm `Get-NetUDPEndpoint -LocalAddress 127.0.0.1 -LocalPort 53` is owned by `verge-mihomo` and `127.0.0.1:<PROXY_PORT>` still exits in the target region.
3. **NRPT rules** (elevated):
   ```powershell
   $ns = 'claude.ai','claude.com','anthropic.com','claude.app','claudeusercontent.com','claudemcpcontent.com','clau.de'
   $names = foreach ($d in $ns) { $d; ".$d" }
   Add-DnsClientNrptRule -Namespace $names -NameServers 127.0.0.1 -DisplayName 'ClaudeIsolation-DNS'
   Clear-DnsClientCache
   ```
   Do not point the rule at the TUN DNS address (e.g. `198.18.0.2`) — it disappears whenever TUN is off. With Clash stopped, these lookups simply fail (fail-closed); proxied traffic does not need local resolution.
4. **Self-check**: `[System.Net.Dns]::GetHostAddresses('api.anthropic.com')`, Python `socket.getaddrinfo` and Node `dns.lookup` must all return `198.18.x.x`; `Resolve-DnsName www.example.com` must still return real addresses. A process that bypasses the proxy now gets an unroutable fake IP for every Anthropic name, so it cannot reach Anthropic directly.

## Phase 5: Auto-Update Gap — Watchdog + Proxy-Side Fallback

Path-bound rules do not cover a **new** `app-<version>\claude.exe` (or new Claude Code / IDE-extension build) until the Apply script runs again, and the launcher-bypass paths from Phase 2 can start that new build directly. Close the gap in layers:

1. **Watchdog** ([../scripts/windows_watchdog.ps1](../scripts/windows_watchdog.ps1)) as a SYSTEM scheduled task (`ClaudeIsolation-Watchdog`, at startup, restart on failure): subscribes to `Win32_ProcessStartTrace` (+ 60 s full scan); a Claude-family process or Chrome Beta running from a path **not** in the `ClaudeIsolation` group is killed, the Apply script is re-run with `-UserProfile`, and the event is logged. It never touches regular Google Chrome. Self-test: a copy of `PING.EXE` named `claude.exe` in `%TEMP%` must be killed within seconds.
2. **Proxy-side fallback on the shared rule port** (covers the seconds before the watchdog reacts, since an unlaunched Claude falls back to the Windows system proxy). In the profile's rule prepend list, route Claude processes to the Claude group — by name **and** by path, because `PROCESS-NAME` case sensitivity is not guaranteed:
   ```yaml
   prepend:
     - 'PROCESS-NAME,Claude.exe,Claude-Dedicated'
     - 'PROCESS-NAME,claude.exe,Claude-Dedicated'
     - 'PROCESS-PATH-REGEX,(?i)\\AnthropicClaude\\,Claude-Dedicated'
     - 'PROCESS-PATH-REGEX,(?i)\\Claude\\claude-code\\,Claude-Dedicated'
     - 'PROCESS-PATH-REGEX,(?i)\\anthropic\.claude-code-,Claude-Dedicated'
   ```
   (Single-quoted YAML keeps backslashes literal, so `\\` is a regex-escaped backslash.) Make sure these rules end up at the **very top** of the final rule list — if a script hoists Claude process rules, match `^PROCESS-(NAME|PATH|NAME-REGEX|PATH-REGEX),`, not just `PROCESS-NAME,`.
3. **Extend the `REJECT` guard** on the shared port beyond the core domains: `claude.site`, `claude.dev`, `claude.new`, `claudepages.dev`, `anthropic.team`, `claudeacademy.com`, `claudemcpclient.com`, `claudestudio.com`, `chatbotclaude.com`.
4. **Clash Verge system-proxy guard** ON, so the system proxy cannot silently end up disabled (an unbound new build would then connect directly).

## Phase 6: Mandatory Verification & Change Control

1. Run [../scripts/windows_setup_firewall.ps1](../scripts/windows_setup_firewall.ps1) (as Administrator) for the quick control-verified 3-way probe. Verdicts are based on **expected content** (`loc=XX` from `cdn-cgi/trace`), never on "the headless page returned something" — a blocked load can still dump an error-page DOM.
2. Run the full read-only invariant audit [../scripts/windows_verify_isolation.ps1](../scripts/windows_verify_isolation.ps1) (as Administrator):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG -SaveBaseline   # once, on a known-good state
   powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG                 # before AND after every change
   ```
   It checks the Clash listener/group (plus a **baseline fingerprint** of listener + group members), shared-port guards and process rules, managed-settings, launchers, Defender rules and **exact WFP filter counts** for every discovered binary, running-but-unbound Claude processes, the watchdog task, NRPT/fake-ip DNS, and live probes (target port → expected country; wrong loopback port and direct → blocked while the unblocked control succeeds). `FAIL` = roll back; `UNVERIFIED` is never a pass.
3. **When an AI agent edits the proxy/firewall setup**: give it hard red lines — never change the dedicated port, listener or group members; never add `DIRECT` to the group; never toggle Clash mode/TUN/system proxy; never run removal modes or disable firewall profiles; never print subscription/node secrets — and require: back up → show diff → wait for confirmation → change → re-run the verifier → roll back on any new `FAIL`.
4. **Claude Desktop & CLI live checks**: `claude` → `/status` shows `C:\Program Files\ClaudeCode\managed-settings.json`; Desktop and CLI work with the proxy up and **fail closed** with the listener stopped or the group on `REJECT`. `Get-NetTCPConnection` is a point-in-time TCP snapshot and does not observe DNS, UDP, or short-lived flows.

## Known Limitations (Windows)

- **Built-in `Administrator` (RID 500)**: UAC admin-approval mode does not apply by default (`FilterAdministratorToken=0`), so Claude Desktop, Claude Code and every command they run are **elevated** and could delete the very rules that protect them (by mistake while "fixing the network", or via prompt injection). Prefer a regular admin account with UAC, or enable admin-approval mode for the built-in account.
- **Child processes are not path-bound**: shells, `node`, `git`, `curl`, MCP servers spawned by Claude Code may reach third-party sites via other nodes or directly. Anthropic-bound traffic from them is still covered (shared-port `REJECT` + NRPT fake-ip). If third-party exposure also matters, run Claude under a dedicated standard Windows account and add per-user WFP filters (`FWPM_CONDITION_ALE_USER_ID`) that allow only `TCP 127.0.0.1:<PROXY_PORT>` — rebuilt inside the same Apply transaction (see the WFP pitfalls above).
- **Off-device exposure**: phones/tablets/other computers logging into the same Claude account, browsers with their own per-profile proxies, and a second proxy client changing the system proxy are outside what this machine can enforce. Do sign-in links and billing only in the dedicated browser.
- Tools that resolve Anthropic names with a hard-coded DoH resolver or connect to hard-coded IPs bypass the NRPT layer (rare).
