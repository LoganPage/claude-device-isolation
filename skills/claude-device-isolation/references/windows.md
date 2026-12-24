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
- **Check the installed version first.** The scripts shipped here use four custom WFP filters per executable. Some installations add more filters, a different listener port or extra guards. Running the bundled installer on those machines can replace stronger rules. Preserve the installed deployment and verifier as a pair. The examples use `17990` for the dedicated listener and `7897` for the shared port. Substitute the actual values throughout.

| Layer | Covers | Gap it leaves |
|---|---|---|
| Dedicated Mihomo listener `127.0.0.1:<PROXY_PORT>` → selector group (approved nodes + `REJECT`) | Everything Claude sends to that port, any domain | Only traffic that actually goes to that port |
| Defender carve-out rules (per binary) | Public IPv4/IPv6, QUIC, WebRTC, direct UDP from Claude binaries | **Not** loopback (Defender permits loopback at max weight) and **not** DNS (sent by `svchost`) |
| Custom persistent **WFP sublayer** (per binary) | Loopback TCP ≠ `<PROXY_PORT>` (e.g. daily `7897`), loopback UDP, all IPv6 | Binaries not yet bound (auto-updates) |
| SYSTEM watchdog and shared-port process rejects | Can detect and stop an unbound Claude image and reject shared-proxy traffic | The first connection may precede detection |
| Shared-port domain and IP rejects plus Windows NRPT | Known destinations on the shared proxy and matching Windows DNS queries | Direct connections to real addresses bypass this combination |
| Managed proxy environment | Children that inherit and honor the proxy settings | Clients may use their own network stack |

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
3. **Windows launchers.** Keep launchers, task actions and deployment scripts in an administrator-controlled directory such as `C:\Program Files\ClaudeIsolation\`. Use fixed executable paths. Verify the expected listener executable and its installation path before opening any protected application.
   1. **Port probe**: test TCP `127.0.0.1:<PROXY_PORT>` (`System.Net.Sockets.TcpClient`, 1000 ms); MessageBox + refuse to launch if down.
   2. **Exit-country check** (catches a group switched to `REJECT`, a dead node, or a listener that is up but routed wrong):
      ```powershell
      $trace = & "$env:SystemRoot\System32\curl.exe" -q -fsS --max-time 8 --proxy "http://127.0.0.1:$ProxyPort" --noproxy 'localhost,127.0.0.1' https://www.cloudflare.com/cdn-cgi/trace 2>$null | Out-String
      $m = [regex]::Match($trace, '(?m)^loc=([A-Z]{2})\r?$')
      if ($LASTEXITCODE -ne 0 -or !$m.Success -or $m.Groups[1].Value -ne $ExpectCountry) { throw 'Exit check failed' }
      ```
      Use the full `curl.exe` path (no PATH hijack) and never log/display the `ip=` line.
   3. **Binding check for both launchers.** Refuse to start if the selected image, required helpers or current port are missing from protected state. Check the effective Defender filters and actual WFP conditions. After an authorized rebind, repeat these checks before starting the application.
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

For an approved installation, copy [windows_apply_firewall.ps1](../scripts/windows_apply_firewall.ps1) to `C:\Program Files\ClaudeIsolation\`. The script writes `ClaudeIsolation-state.json` beside itself. Running it replaces filters under its provider. Back up the current policy and scripts before making changes.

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
- Stage a new Defender batch and validate its stored filters before committing a WFP transaction. WFP transactions cover only WFP. Serialize deployments, retain the last protected set, and check that the new inventory includes every still-present protected path. Windows can mark identical staged rules as duplicates. Verify effective enforcement in `ActiveStore` before and after pruning. After commit, retain the new blocking rules even if state publication fails. Write state through a temporary file and atomic replacement. These are hardening requirements for custom deployers. The bundled script can remove a new batch on a late error.
- Expect **four WFP filters per executable** with the bundled script. Check the action, persistence, layer, image identity, protocol, address, port and comparison operators for each filter. A matching count alone cannot prove coverage.
- An optional stricter policy adds four IPv4 blocks per path. Compare the destination address below and above `127.0.0.1` and the IP protocol number below and above TCP (6). Together with the original four, these eight filters leave only TCP to the approved loopback endpoint. Validate alternate loopback addresses and local IPC. Update the installer, watchdog and verifier together before requiring eight filters.
- Anything else you add to the same provider (e.g. per-user filters) is wiped by the next Apply run, which the watchdog triggers automatically. Either rebuild it inside the same Apply transaction or use a separate provider.

### Binaries That Must Be Bound
- Inventory every executable under `C:\Program Files\Google\Chrome Beta\Application\`, including staged updates and versioned helpers. The bundled script selects the main `chrome.exe` by default.
- Include the Squirrel root stub, `Update.exe`, the real `app-<version>\claude.exe`, `squirrel.exe` and resource helpers. The bundled discovery excludes `squirrel.exe`. Supply additional reviewed paths with `-ExtraExePaths` and preserve them on **every** rebind, including automatic runs. Verify update functionality after the change.
- `%USERPROFILE%\.local\bin\claude.exe` (native Claude Code CLI)
- `%APPDATA%\Claude\claude-code\<version>\...\claude.exe` (Claude Code downloaded by Claude Desktop — new folder per version)
- `%USERPROFILE%\.vscode|.cursor|.windsurf\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe` (IDE extension — new folder per version)
- For MSIX, inspect `Get-AppxPackage -AllUsers`, verify the publisher and derive each package SID from its actual family name. A staged package may be absent from current-user results. Verify Defender package rules separately from WFP path rules. Include current image paths if your loopback policy uses executable identities.
- Keep shared shells, runtimes and IDE hosts usable for unrelated work. See [child-process isolation](#child-process-isolation) for the scope of the remaining risk.

## Phase 4: DNS Leak Prevention (NRPT → Clash fake-ip)

Windows DNS Client can resolve names on behalf of an application. A path rule for the application does not control those service queries. NRPT can steer matching Windows resolver queries to a local DNS listener.

Use only the 17 suffixes in [`GUARDED_DOMAINS`](./proxy.md#global-script-scriptjs) for this DNS policy. Keep the five port-specific rules in Phase 5 out of NRPT. NRPT applies machine-wide to those namespaces. Review the impact on other applications first.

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
3. **Review effective NRPT policy** in an elevated PowerShell session. The following audit reports missing or conflicting mappings without changing them.
   ```powershell
   $ns = @(
       'anthropic.com','anthropic.team','claude.ai','claude.com','claude.app','claude.dev',
       'claude.new','claude.site','claudeusercontent.com','claudemcpcontent.com',
       'claudemcpclient.com','claudeacademy.com','claudepages.dev','claudestudio.com',
       'chatbotclaude.com','clau.de','servd-anthropic-website.b-cdn.net'
   )
   $names = foreach ($d in $ns) { $d; ".$d" }
   $policy = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
   foreach ($name in $names) {
       $hits = @($policy | Where-Object { @($_.Namespace) -contains $name })
       if (!$hits.Count -or @($hits | Where-Object { ($_.NameServers -join ',') -ne '127.0.0.1' }).Count) {
           Write-Warning "Review NRPT mapping for $name"
       }
   }
   ```
   After approval, add only absent entries with `Add-DnsClientNrptRule -Namespace $missing -NameServers 127.0.0.1 -DisplayName 'ClaudeIsolation-DNS'`, where `$missing` contains reviewed, absent namespaces. Resolve conflicts at their policy source first. A guard should recheck all 34 mappings on startup and periodically, log repairs and avoid changing unrelated namespaces.
4. Confirm the effective policy and DNS listener owner before testing resolution. Check that covered names resolve within the configured fake-IP pool, with no unexpected real AAAA answers. Use a neutral control for ordinary DNS. A fake IP can still be routed by a TUN or other forwarder. Validate routing separately.

## Phase 5 — Shared-port rejection and updates

1. Install the [SYSTEM watchdog](../scripts/windows_watchdog.ps1) from a protected directory. It reacts to process-start events. The bundled 60-second wait is an idle timeout, so a busy event stream can delay a full scan. A termination or rebind log alone cannot establish protection before the first connection.
2. Apply the [shared-port rule order](./proxy.md#shared-port-rule-order) at the final rule composition step. Keep the ten process rejects first. Put the five port-specific rejects next, before broader subscription rules. Use `REJECT,no-resolve` for each published inbound network. A shared-port route to the dedicated group still violates the dedicated-port requirement.
   - On the daily port only (default `7897`), reject `ant.dev` and `antspace.dev` including subdomains. Match `anthropic.auth0.com`, `anthropic-com.ghost.io` and `anthropic.com.cdn.cloudflare.net` exactly. Leave DNS, all 34 NRPT mappings and other listeners unchanged.
   - Check the five enabled `AND` rules in the active controller's `/rules` response after reload. The bundled PowerShell verifier does not inspect these logical rules. Do not send requests to these hosts over the shared port.
3. For a hardened deployment, monitor new and renamed executables, rescan on a fixed timer and check every binding again after deployment. Require verified rules before a launcher starts an image. Treat new-file notifications as an optimization. Directory moves, missed events and alternate entry points can still create a race.
4. Monitor scan and DNS heartbeat age, listener ownership and exit country. On a wrong exit or repeated failed checks, block affected traffic and alert. Verify recovery before resuming. A neutral country probe samples one route at one time. Test listener-specific routing and failure behavior separately.

### Child-process isolation

A Claude process can launch PowerShell, Python, Node, Git or an MCP server. Windows [Application Layer Enforcement](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-) can match the executable path or user. A path rule on the parent does not extend to an arbitrary child.

| Where a child connects | What to check |
|---|---|
| Dedicated listener | The approved exit is active, and Anthropic requests cannot match third-party exceptions. |
| Shared proxy | The first applicable rule rejects the destination or protected process. |
| Direct to a published inbound IP | A separate machine-wide outbound deny can block the connection even if the child ignores proxy settings. |
| Direct to another address, including a shared CDN | An independent resolver, cached address or literal IP can bypass NRPT. The published network list cannot cover every such destination. |

**Optional direct-IP control.** Obtain approval for the machine-wide effect. Verify [Anthropic’s inbound ranges](https://platform.claude.com/docs/en/api/ip-addresses) and confirm that the proxy reaches an upstream relay outside those ranges. In this topology the rule can cover every program, including the proxy. A proxy configured for direct origin access will also be blocked. Use a distinct rule group so a per-image deployment cannot prune it.

```powershell
# Example for a new deployment after checking the inbound list and existing rules.
$ranges = @('160.79.104.0/23','153.61.224.0/22','2607:6bc0::/48')
New-NetFirewallRule -Name ClaudeIsolation_ApiDeny -DisplayName 'Block direct Anthropic connections' `
    -Group ClaudeDirectDeny -Direction Outbound -Action Block -Enabled True `
    -Profile Any -Program Any -Protocol Any -RemoteAddress $ranges -ErrorAction Stop
```

Manage an existing rule in place. Verify `ActiveStore`, including all profiles, address masks, protocol, program, service, interface and user scope. No exceptions are required for this relay topology. Do not block entire shared CDN ranges or globally restrict common development tools.

**If every descendant must be confined**, use a separately enforced execution boundary that applies before the first socket opens. Permit only the dedicated loopback endpoint inside that boundary. This also forces unrelated traffic from those children through the proxy. Neither the bundled watchdog nor a process-tree inventory supplies that guarantee. Native Windows lacks [Claude Code Bash sandboxing](https://code.claude.com/docs/en/sandboxing), and even on supported platforms command hooks and local MCP servers require separate checks.

Test a child and grandchild against a neutral endpoint through the dedicated listener, through a wrong port and directly. Compare with the same tool started outside Claude. Test IPv4, IPv6, alternate loopback addresses and an unavailable listener in an isolated test session. Use an independent control and require evidence of denial. Record uncovered descendants and untested paths explicitly.

## Phase 6: Mandatory Verification & Change Control

1. The [setup script](../scripts/windows_setup_firewall.ps1) **changes firewall rules and managed settings**. Use it only for an approved installation. On an existing deployment use the matching verifier. Never infer a block from an empty page, a timeout or an unrelated browser failure.
2. Run the [bundled verifier](../scripts/windows_verify_isolation.ps1) as Administrator only on a compatible deployment. It reads local configuration and performs live probes. Substitute the approved port and country.
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG -SaveBaseline   # once, on a known-good state
   powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG                 # before AND after every change
   ```
   Inspect individual results, including warnings. The bundled verifier accepts some process routes to a proxy group, checks a smaller DNS inventory, assumes four filters per path and expects a direct listener-to-group binding. It does not validate all three CIDRs, hardened watchdog heartbeats or listener-specific sub-rules. Its exit code can be zero with unverified checks. Treat critical missing evidence as `UNVERIFIED` and preserve the baseline until it is resolved.

   For a listener with its own sub-rules, verify the final catch-all selects the approved group. Check all earlier rules against protected roots and subdomains, and verify unrelated exceptions remain unchanged. Compare the active selectors and exit country after reloading. Do not remove working sub-rules to satisfy an incompatible verifier.
3. **When an AI agent edits the proxy/firewall setup**: give it hard red lines — never change the dedicated port, listener or group members; never add `DIRECT` to the group; never toggle Clash mode/TUN/system proxy; never run removal modes or disable firewall profiles; never print subscription/node secrets — and require: back up → show diff → wait for confirmation → change → re-run the verifier → roll back on any new `FAIL`.
4. **Claude Desktop & CLI live checks**: `claude` → `/status` shows `C:\Program Files\ClaudeCode\managed-settings.json`; Desktop and CLI work with the proxy up and **fail closed** with the listener stopped or the group on `REJECT`. `Get-NetTCPConnection` is a point-in-time TCP snapshot and does not observe DNS, UDP, or short-lived flows.

## Known Limitations (Windows)

- **Built-in `Administrator` (RID 500)**: UAC admin-approval mode does not apply by default (`FilterAdministratorToken=0`), so Claude Desktop, Claude Code and every command they run are **elevated** and could delete the very rules that protect them (by mistake while "fixing the network", or via prompt injection). Prefer a regular admin account with UAC, or enable admin-approval mode for the built-in account.
- Report unbound descendants separately from verified application paths. Even a working [direct-IP guard](#child-process-isolation) leaves exposure outside the published ranges.
- **Off-device exposure**: phones/tablets/other computers logging into the same Claude account, browsers with their own per-profile proxies, and a second proxy client changing the system proxy are outside what this machine can enforce. Do sign-in links and billing only in the dedicated browser.
- VM-backed execution needs its own verified network boundary. If VM traffic is outside the host policy, keep that feature disabled until it has been tested.
