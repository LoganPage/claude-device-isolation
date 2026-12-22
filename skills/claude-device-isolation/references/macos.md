# macOS Runbook: Trace Cleanup, Launchers & Firewall (LuLu Free / Vallum 6)

## Phase 1: From-Scratch Clean-Slate Trace Wipe (For a New Account After Ban / Account Switch)

Goal: eliminate **every** local credential, Org/Account UUID, `userID`, `anthropic-device-id`, `ajs_anonymous_id`, cookie, LocalStorage/IndexedDB, GPU cache, and IDE extension token from the previous account **before** the new account ever logs in—without breaking unrelated websites or user work backups.

Run [../scripts/macos_audit_claude.py](../scripts/macos_audit_claude.py) first to inventory everything on disk, confirm scope with the user (preserve personal work backups & active firewall/proxy infrastructure), then execute Steps 1–7 in order:

### Step 1: Quit All Claude & Browser Processes First
Quit every running Claude Desktop, Claude Code CLI, dedicated browser, and regular browser so nothing flushes old state back to disk on exit:
```bash
osascript -e 'tell application "Claude" to quit' 2>/dev/null || true
osascript -e 'tell application "Google Chrome Beta" to quit' 2>/dev/null || true
osascript -e 'tell application "Google Chrome" to quit' 2>/dev/null || true
osascript -e 'tell application "Safari" to quit' 2>/dev/null || true
pkill -f "/Applications/Claude.app" 2>/dev/null || true
```

### Step 2: Sign Out & Uninstall Old Binaries / CLI (Optional Clean Reinstall)
If starting completely from scratch or migrating off legacy custom-build wrappers:
```bash
claude auth logout 2>/dev/null || true
claude uninstall 2>/dev/null || true
npm uninstall -g @anthropic-ai/claude-code 2>/dev/null || true
brew uninstall --cask claude-code 2>/dev/null || true
rm -rf ~/.local/bin/claude /Applications/Claude.app
```

### Step 3: Purge Keychain Credentials & Safe Storage Keys
1. **Login Keychain (`login.keychain-db`)**:
   ```bash
   for svc in \
     "Claude Safe Storage" \
     "Claude Code-credentials" \
     "claude-code" \
     "claude-code-credentials" \
     "com.anthropic.claudefordesktop" \
     "Chrome Beta Safe Storage"; do
     security delete-generic-password -s "$svc" 2>/dev/null || true
   done
   ```
   *(Also run `security dump-keychain ~/Library/Keychains/login.keychain-db | grep -iE 'claude|anthropic'` to catch any hashed variants like `Claude Code-credentials-<hash>` created by custom `CLAUDE_CONFIG_DIR`.)*
2. **Manual Blind Spot (Required)**: macOS **Passwords app / iCloud Keychain** (Data Protection Keychain) cannot be read or deleted by `security`. Instruct the user to search `claude` and `anthropic` in **Passwords** and **Keychain Access → Local Items / iCloud** and remove any saved passwords, passkeys, or Sign in with Apple entries.

### Step 4: Back Up Personal Configs, Then Wipe Official App Data, CLI State, Env Vars & Deep Caches
Before deleting `~/.claude`, back up any user-authored `CLAUDE.md`, custom `skills/`, or MCP definitions to a safe backup folder outside `~/.claude` (never touch project source repositories):
```bash
# Optional: preserve user-authored prompts/skills (inspect before restoring into a new account so no old tokens/IDs carry over)
mkdir -p ~/Desktop/claude-config-backup
for item in CLAUDE.md skills agents commands; do
  [[ -e "$HOME/.claude/$item" ]] && cp -R "$HOME/.claude/$item" ~/Desktop/claude-config-backup/
done

# Official Claude Desktop (Account/Org UUIDs, cowork-file-preview Trust Tokens/LocalStorage, plan history, git-shadow)
rm -rf ~/Library/Application\ Support/Claude
rm -rf ~/Library/Caches/com.anthropic.claudefordesktop*
rm -rf ~/Library/HTTPStorages/com.anthropic.claudefordesktop*
rm -f  ~/Library/Preferences/com.anthropic.claudefordesktop*.plist
rm -rf ~/Library/Saved\ Application\ State/com.anthropic.claudefordesktop*.savedState
rm -rf ~/Library/Logs/Claude

# Official Claude Code CLI (userID, telemetry/statsig IDs, projects, sessions, XDG dir)
rm -rf ~/.claude ~/.claude.json ~/.claude.json.backup ~/.config/claude-code
rm -rf ~/.local/share/claude ~/.local/state/claude ~/.cache/claude
rm -rf ~/Library/Caches/claude-cli-nodejs

# Check shell profiles for residual ANTHROPIC_* / CLAUDE_* variables (remove stale keys/tokens manually)
grep -rnE '^\s*(export\s+)?(ANTHROPIC_|CLAUDE_)' ~/.zshrc ~/.zprofile ~/.zshenv ~/.bash_profile ~/.bashrc 2>/dev/null || true

# Deep macOS caches & crash/recent traces (almost always missed)
DARWIN_C=$(getconf DARWIN_USER_CACHE_DIR)
DARWIN_T=$(getconf DARWIN_USER_TEMP_DIR)
rm -rf "${DARWIN_C}com.anthropic.claudefordesktop" "${DARWIN_C}com.anthropic.claudefordesktop.helper"
rm -f  "${DARWIN_T}"_private_tmp_claude-*
rm -rf /private/tmp/claude-*
rm -f  ~/Library/Application\ Support/CrashReporter/Claude*.plist
rm -f  ~/Library/Application\ Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.anthropic.claudefordesktop.sfl*

# Flush macOS preference cache in memory
killall cfprefsd 2>/dev/null || true
```

### Step 5: Reset Dedicated Browser Profile & Surgically Clean Regular Browsers *(Full Disk Access required for regular browsers)*
1. **Reset Dedicated Claude Browser Profile** (nuke & recreate empty so zero old cookies/fingerprints/LocalStorage/extensions survive):
   ```bash
   rm -rf ~/Library/Application\ Support/ClaudeBrowserProfile
   rm -rf ~/Library/Caches/Google/Chrome\ Beta  # or Brave/Edge dedicated cache
   ```
   *(Also wipe any legacy custom browser profile/cache such as `~/Library/Application Support/ClaudeGuard/Chrome` & `~/Library/Caches/ClaudeGuard/Chrome`.)*
2. **Safari (Surgical — preserves all other sites)**:
   - Stop `com.apple.Safari.History` and `nsurlstoraged` first.
   - Parse `~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies`, drop ONLY cookies whose domain matches `claude` or `anthropic` (eliminates `anthropic-device-id`, `ajs_anonymous_id`, `cf_clearance`, `__cf_bm`, `__ssid`), rebuild pages, recompute the big-endian 32-bit checksum (`sum(page[0::4]) & 0xFFFFFFFF` across all pages), preserve the trailing Apple policy `bplist00` after the 4-byte checksum, and atomically replace.
   - Walk `~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData` and delete any hash directory whose `origin` file contains `claude.ai` or `anthropic.com`.
   - Delete matching `claude.ai`/`anthropic.com` rows from `~/Library/Safari/History.db` (`history_visits` + `history_items` + `history_tombstones`), then `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;`.
3. **Google Chrome / Edge / Brave** (must be fully quit first!):
   - Delete matching `claude`/`anthropic` rows (and `stripe.com` rows if web Stripe checkout was previously used on the banned account) from `Cookies` / `Network/Cookies`, `Reporting and NEL`, `History`, `Network Action Predictor`, `Shortcuts`, and prune `claude.ai` / `claude.com` / `anthropic.com` keys from `Preferences` JSON; remove any installed Claude extension (`fcoeoabgfenejglbffodgkkbkcdhcgfn`). *(Similarly include `stripe.com` when cleaning Safari `Cookies.binarycookies` / `WebsiteData` or Firefox if web checkout was used.)*
   - Note on `Local Storage/leveldb`: byte hits in `.ldb` files may be already-deleted tombstones (`type=0x00` in the 8-byte internal key trailer) waiting for compaction; verify before modifying LevelDB.
4. **Firefox**: clean matching rows from `cookies.sqlite`, `places.sqlite`, and delete `storage/default/*claude*` / `*anthropic*`.

### Step 6: Check IDE Extensions
If the banned account was used inside IDE extensions, sign out and clear extension storage in VS Code / Cursor / Windsurf (`~/.vscode/extensions`, `~/.cursor/extensions`, `~/Library/Application Support/Code|Cursor/User/globalStorage`) and JetBrains IDEs.

### Step 7: Post-Wipe Verification Gate (Before New Account Login)
1. Re-run [../scripts/macos_audit_claude.py](../scripts/macos_audit_claude.py) and inspect both `FOUND` and `UNVERIFIED` counts. Never claim "0 traces" if `UNVERIFIED > 0` (e.g., TCC-blocked browser folders or iCloud Passwords app still require manual verification or Full Disk Access).
2. Ensure the new account uses a **clean exit IP/node** (do not reuse a flagged/dirty exit IP), fresh account credentials/payment method, and launches strictly through the isolated browser/desktop launchers behind the verified firewall.
3. Optional: reboot once to clear any residual in-memory `lsd` / `sharedfilelistd` / `mDNSResponder` caches.

## Phase 2: Dedicated Browser & Desktop Launchers

1. **Install `Google Chrome Beta`**: `brew install --cask google-chrome@beta` → `/Applications/Google Chrome Beta.app` (`com.google.Chrome.beta`).
2. **Pre-seed Clean Profile** (`~/Library/Application Support/ClaudeBrowserProfile/Default/Preferences`):
   ```json
   {
     "dns_over_https": {"mode": "off"},
     "net": {"network_prediction_options": 2},
     "webrtc": {"ip_handling_policy": "disable_non_proxied_udp"},
     "browser": {"has_seen_welcome_page": true},
     "signin": {"allowed": false}
   }
   ```
3. **Browser Launcher `.app`** (`~/Applications/Claude 专用浏览器.app`):
   - Pre-flight check `/usr/bin/nc -z -w 1 127.0.0.1 <PORT>` (alert and refuse to launch if proxy is down).
   - Launch `/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta` with `--user-data-dir`, `--proxy-server`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.
4. **Desktop Launcher `.app`** (`~/Applications/Claude 桌面端（新加坡家宽）.app`):
   - **Must use `/usr/bin/open -a "/Applications/Claude.app" --env ... --args ...`** (do NOT background `Claude` inside a shell script `.app`, because macOS LaunchServices kills child processes when the wrapper exits!).
   - **Must NOT pass `--host-resolver-rules`** (Claude Desktop `6.28899.6+` refuses to start with exit code 1). Pass `--proxy-server`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, plus `--env HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY/CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`.
5. **Avoid Spotlight Ghost Icons**: If old project `build/` or `backups/` directories contain legacy `.app` bundles, unregister via `lsregister -u` and archive them with `ditto -c -k --keepParent` into `.app.zip`.

## Phase 3: OS Firewall Rules (Choose Option A: LuLu Free, or Option B: Vallum 6)

| Feature | Option A: **LuLu 4.x (Free, Open-Source)** | Option B: **Vallum 6 (Paid, $15)** |
| :--- | :--- | :--- |
| **Cost & Install** | Free (`brew install --cask lulu`) | $15 single license (`vallumfirewall.com`) |
| **Blocks direct public IP / DNS / QUIC** | Yes (`allowDNS = false`) | Yes (place rules above `53/5353`) |
| **Blocks wrong loopback port (e.g. `7897`)** | **Yes** (when `allowLocalHost = false`) | **Yes** for apps with `Pass 127.0.0.1:17990 (Quick)` + `Block All (Quick)` (child binaries spawned outside sandbox need `allowUnsandboxedCommands: false`) |
| **Chrome vs Chrome Beta collision** | **Watch out!** Both helpers share `com.google.Chrome.helper` (`EQHXZ8M8AV`) — use **Brave/Edge** or Directory Rules for both | No collision (matches by `.app` bundle path) |
| **Rule Portability** | Manual GUI or `/Library/Objective-See/LuLu/rules.plist` | Native `Import/Export` in registered version |

### Option A: LuLu 4.x (Free & Open-Source)

1. **Install**: `brew install --cask lulu`, open `LuLu.app`, and approve the Network Extension in **System Settings → General → Login Items & Extensions → Network Extensions**.
2. **Global Settings (`LuLu → Settings → Rules`)**:
   - **Allow Apple Programs (`allowApple`)**: **ON** (keeps macOS system services quiet).
   - **Allow DNS Traffic (`allowDNS`)**: **OFF** (prevents direct UDP 53 DNS leaks from isolated apps; `mDNSResponder` is covered by Apple Programs).
   - **Allow Localhost (`allowLocalHost`)**:
     - Set **OFF** for maximum strictness (blocks even accidental connections to `127.0.0.1:7897` while allowing `127.0.0.1:17990`; you may click Allow once for any local dev tools).
     - Or set **ON** if you want zero localhost popups (still blocks 100% of public internet; rely on the launchers to pin `17990`, matching Vallum 6 behavior).
3. **CRITICAL Pitfall — `Google Chrome` vs `Google Chrome Beta` Helper Signing ID Collision**:
   - Both `/Applications/Google Chrome.app/.../Google Chrome Helper (Aperitif).app` and `/Applications/Google Chrome Beta.app/.../Google Chrome Helper (Aperitif).app` carry the **exact same code-signing key**: `com.google.Chrome.helper` + Team ID `EQHXZ8M8AV`.
   - If LuLu has a broad Allow rule keyed by `com.google.Chrome.helper:Developer ID Application: Google LLC (EQHXZ8M8AV)` (created automatically when daily Chrome runs), Chrome Beta's NetworkService can match it and bypass your block rule!
   - **Two clean fixes**:
     1. *(Recommended for LuLu users)* Use a **different Chromium browser** as the dedicated Claude browser — e.g. **Brave** (`brew install --cask brave-browser`, `/Applications/Brave Browser.app`) or **Microsoft Edge** (`/Applications/Microsoft Edge.app`) — which have completely separate Team IDs and Helper signing IDs from Google Chrome.
     2. *(If using `Google Chrome Beta` with LuLu)* Delete the shared `com.google.Chrome.helper` signing-ID rule in LuLu, and add **Directory Rules (`/*`)** for **both** `/Applications/Google Chrome.app/*` (Allow `*:*`) and `/Applications/Google Chrome Beta.app/*` (Allow `127.0.0.1:17990` + Block `^.*$:*`), then verify with `macos_verify_firewall.py`.
4. **Add LuLu Directory Rules (`/*`) — Survives Auto-Updates & Covers All Helpers**:
   In LuLu **Rules → Add Rule**, create **two rules per directory** (replace `<DEDICATED_BROWSER>` with `Brave Browser.app`, `Microsoft Edge.app`, or `Google Chrome Beta.app`):
   - **Directories to lock**:
     1. `/Applications/<DEDICATED_BROWSER>/*`
     2. `/Applications/Claude.app/*` (covers `Claude`, `Claude Helper`, `chrome_crashpad_handler`, `ShipIt`)
     3. `~/Library/Application Support/Claude/claude-code/*` (embedded Claude Code binary)
     4. `~/Library/Caches/com.anthropic.claudefordesktop.ShipIt/*` (Claude Desktop auto-updater staging)
     5. **Standalone Claude Code CLI** (if installed natively/Homebrew): `~/.local/share/claude/*`, `~/.local/bin/claude`, and `/opt/homebrew/Caskroom/claude-code/*` (check actual target with `readlink -f "$(which claude)"`).
   - **Two rules for each target**:
     - **Rule 1 (ALLOW proxy)**: Scope/Path = `<dir>/*`, Action = **Allow**, Remote Address = `127.0.0.1`, Remote Port = `17990`
     - **Rule 2 (BLOCK all else)**: Scope/Path = `<dir>/*`, Action = **Block**, Remote Address = `^.*$` (**Regex checked**), Remote Port = `*`
   - *(Tip: Check that no duplicate wildcard `Allow *:*` rule exists for `com.anthropic.claudefordesktop*` or the dedicated browser. Also note explicit boundaries: npm/Node-hosted CLI, MCP child processes, and IDE hosts run under separate binaries and must be audited separately — on macOS/Linux, Anthropic's official `processWrapper` setting can wrap Claude Code background/child processes with network controls.)*

### Option B: Vallum 6 (Paid, $15)

1. **Mandatory Preferences Hardening (Do First — Prevents Silent Auto-Allow)**:
   - By default, Vallum 6's notification timeout **passes the connection and writes a permanent rule**, turning `Ask` into silent `Pass`!
   - Open **Vallum Configurator → Preferences**:
     - **Alerts**: `Notifications expire after` = **`30 seconds`**, `When expired connection is` = **`blocked`**, `When expired generate a` = **`temporary rule that expires after 2 minutes`** (never `persistent rule marked as 'unconfirmed'`).
     - **General**: Check **all** boxes under `Require authentication to:` (`Edit firewall configuration`, `Enable/Disable network filter`, `Quit Vallum`).
2. **Critical Ordering & Team ID Rules (`Q6L2SF6YDW`)**:
   - Vallum's default outbound rules include `Ask`, `Pass DHCP`, and `Pass DNS and mDNS connections` (`UDP 53/5353`). All Claude/Browser rules **must be `Quick` and placed above `Ask` and `Pass DNS and mDNS connections`**.
   - Keep rules **0–3** as per-app rules for `/Applications/Google Chrome Beta.app` (`Pass 127.0.0.1:17990 TCP` + `Block All`) and `/Applications/Claude.app` (`Pass 127.0.0.1:17990 TCP` + `Block All`).
   - Right below rule **3** (and above `Ask` / DNS), add **Developer Team Identifier = `Q6L2SF6YDW`** rules (`Quick` checked, `Extra Parameters → Comment` tagged for monitoring) so auto-updating embedded Claude Code binaries (`claude-code/<ver>/...`, `claude-code-fixed/...`) stay locked across updates:
     - `CG-T1 Anthropic→17990`: `Pass`, `Quick`, `tcp`, `IPv4`, `127.0.0.1`, port `17990`
     - `CG-T2 Anthropic→loopback4 eph`: `Pass`, `Quick`, `tcp`, `IPv4`, `127.0.0.1`, ports **`49152:65535`** *(note: Vallum's `Target Ports` token field requires a **colon `:`**, not a hyphen `-`, then press Return to confirm `RULE PREVIEW` shows `ports 49152:65535`)*
     - `CG-T3 Anthropic→loopback6 eph`: `Pass`, `Quick`, `tcp`, `IPv6`, `::1`, ports **`49152:65535`** *(needed so Claude Code's internal Seatbelt sandbox proxy works)*
     - `CG-T4` (local LAN allow): **omit by default**. Check `ipconfig getifaddr en0` first: if the address is this Mac's own LAN IP, the rule lets Claude reach any local service listening on all interfaces, which can include the shared proxy port. If a LAN device is really needed, allow only its exact IP and port.
     - `CG-T5 Anthropic block rest`: `Block`, `Quick`, `Any` protocol, `Any` version, `Any` target/port
3. **CRITICAL Subprocess Boundary & `managed-settings.json` Sandbox Lock**:
   - Live verification proved that Vallum Team ID rules (`Q6L2SF6YDW`) lock the `claude` process itself (blocking `127.0.0.1:7897`, direct public IPs, and UDP 53), **but do NOT cover external child processes spawned outside Claude Code's sandbox** (e.g., `/usr/bin/curl -x http://127.0.0.1:7897` executed with `dangerouslyDisableSandbox: true` succeeded with HTTP `200`).
   - **Mandatory fix**: Add `"sandbox": {"enabled": true, "allowUnsandboxedCommands": false, "failIfUnavailable": true}` into `/Library/Application Support/ClaudeCode/managed-settings.json` (`root:admin 0644`, atomic replace). After restarting Claude Desktop, even `dangerouslyDisableSandbox: true` requests are forced inside Seatbelt (0ms `exit=7` / `PermissionError` against `7897` and `1.1.1.1:443`) and can only traverse `claude`'s internal sandbox proxy (which is locked to `17990`).
   - `failIfUnavailable: true` is meant to make Claude Code refuse to start when the sandbox cannot be used, instead of continuing without it.
   - If `egress-pin.json` stores `managed_settings_sha256`, update that one field in the same change and roll both files back together. Do not regenerate the whole pin for this: that also re-locks the node and exit IP.
   - **Remaining boundary**: MCP servers and hooks run outside the Bash sandbox and still rely on proxy env vars.
4. **Never Script-Edit `vallum.conf` Directly**:
   - `/Library/Application Support/Vallum/Vallum 6/vallum.conf` is a nested `NSKeyedArchiver` binary owned by `root:admin`, and `it.murus.Vallum.AFW` is a SIP-protected System Extension. Always edit rules in **Vallum Configurator GUI** (you may read/audit `vallum.conf` offline with `plistlib`).
5. **`NEFilterDataProvider` `nc -z` Verification Pitfall**:
   - Zero-I/O `nc -z` can falsely print `succeeded! exit=0` on macOS Network Extension content filters even when Vallum drops the flow (`connect()` completes before payload drop). Always test real blocking with a TLS/data-sending neutral probe such as `/usr/bin/curl --noproxy '*' -m 40 -sS -o /dev/null -w '%{http_code}\n' https://example.com; echo "exit=$?"` (expect `SSL_ERROR_SYSCALL` / `000` / non-zero exit).
6. **Repeated Prompts for the Regular Browser**:
   - Vallum sometimes sees only a server IP and cannot match it to a domain. A site can then keep prompting, or be blocked for 2 minutes after each missed prompt, even though its domain is already allowed.
   - Before adding a rule, read the temporary block rules in `vallum.conf` to see which IPs were blocked. Then add a `Pass` rule for the **regular browser only**. Example for iCloud in Google Chrome: domains `icloud.com`, `icloud-content.com` and `apple.com`, plus network `17.0.0.0/8` (Apple's own range).
   - Use a wide IP range only when one company owns all of it, never a shared CDN range. Never add such rules to Claude, Chrome Beta or the Team ID `Q6L2SF6YDW`. Leave the 30-second block-on-timeout setting on.

## Phase 4: System DNS Hardening (`/etc/resolver/`), Egress Pinning & 30s Background Monitor

### 1. System DNS (`/etc/resolver/`) — Eliminate Plaintext ISP DNS Leaks
Even when apps use `--proxy-server=http://127.0.0.1:17990`, any local process resolving a Claude domain via macOS's default resolver (e.g., `114.114.114.114`) leaks plaintext DNS queries and receives real public IPs.
- Create `/etc/resolver/<domain>` (`root:wheel 0644`) for all **17 Claude/Anthropic domains** (matching `proxy.md`) with:
  ```text
  nameserver 127.0.0.1
  port 1055
  timeout 2
  ```
- Flush cache (`dscacheutil -flushcache && sudo killall -HUP mDNSResponder`).
- Verify with `scutil --dns` (shows `127.0.0.1` port `1055`) and `dscacheutil -q host -a name claude.ai` (must return `198.18.x.x` fake-ip, never a real public IP).
- **IPv6 check (recommended on networks with public IPv6)**: Keep `dns.ipv6: false` in Clash profile Merge, and check `networksetup -getinfo Wi-Fi | grep -i ipv6`. Although Vallum/LuLu already block non-loopback IPv6 for Claude apps, switching to link-local IPv6 (`sudo networksetup -setv6linklocal Wi-Fi`; revert with `-setv6automatic`) prevents accidental IPv6 bypass when moving onto ISPs/hotspots that hand out routable IPv6.

### 2. Egress Pinning (`egress-pin.json`), Launcher Preflight & 30s Auto-Kill-Switch Monitor
A simple `nc -z 127.0.0.1 17990` check in launchers cannot detect node switches, port hijacking, or silent drift. Harden launchers and runtime with:
1. **Root-Owned Pin File** (`/Library/Application Support/ClaudeGuard/egress-pin.json`, `root:wheel 0644`, generated interactively via `sudo` after verifying `https://www.cloudflare.com/cdn-cgi/trace` through `127.0.0.1:17990`):
   ```json
   {
     "node": "<exact locked Clash node name>",
     "country": "SG",
     "ip_sha256": "<sha256 of locked exit IP>",
     "managed_settings_sha256": "<sha256 of managed-settings.json>",
     "created": "<ISO-8601 UTC>"
   }
   ```
2. **Shared Checker (`/Library/Application Support/ClaudeEgressMonitor/preflight.py`, `root:wheel 0755`, CLT `python3 -I -B`, stdlib-only)**:
   - `--mode launcher --app claude|browser` (invoked by both launchers after `nc -z` and before `open`/`nohup`): verifies `egress-pin.json` ownership/permissions (`uid 0`, not symlink, not group/world-writable), `127.0.0.1:17990` listener is `root`-owned `verge-mihomo`, zero non-loopback TCP connections from Claude/Chrome Beta trees, Clash `mode == "rule"` & locked node selected (blocks launch if `REJECT`), all 17 `/etc/resolver/*` files intact, `managed-settings.json` SHA-256 matches, `it.murus.Vallum.AFW` running & `CG-T1`/`CG-T5` above DNS rule, any already-running Claude/Chrome Beta instance carries `--proxy-server=http://127.0.0.1:17990`, and live `cdn-cgi/trace` via `17990` matches pinned country & `ip_sha256`.
   - `--mode monitor` (invoked every 30s by `/Library/LaunchAgents/local.claude-egress-monitor.plist`, `root:wheel 0644`, **zero external network requests**): runs all local checks plus `verge.yaml` (`enable_proxy_guard: true`, clean `system_proxy_bypass`), `scutil --proxy` (warns after 2 consecutive failures), and loopback ephemeral port (`49152-65535`) rogue HTTP `CONNECT` listener detection. On any **Critical** failure (listener hijack, non-loopback Claude connection, node drift away from pin, Vallum daemon down), automatically calls Clash unix socket `PUT /proxies/<GROUP> {"name":"REJECT"}` and posts a macOS notification.
3. **Keep the Monitor Root-Owned**: a script in the user's home can be rewritten by anything running as that user. Keep the script, its parent folder and the LaunchAgent plist owned by root. The LaunchAgent still runs as the logged-in user; only editing needs an administrator. When moving from an older `~/Library` install, update both launchers and unload and remove the old LaunchAgent, so that two monitors never run at once.
4. **Confirm the Cut-Off**: sending `REJECT` is not proof that traffic stopped.
   - Read the group back and require `now == "REJECT"`; retry a few times within a short time limit.
   - Close existing connections whose `chains` contain the Claude group, because connections opened earlier can stay on the old node. Then list connections again: a `DELETE` can return `204` without closing anything.
   - Notify with the actual result: cut off, not confirmed, or failed (tell the user to quit Claude now).
   - If the Clash control socket fails, still run the remaining local checks.
5. **Check Rule Contents, Not Just Comments**: compare each Claude rule's action, `Quick` flag, target, ports, protocol and order. Start new checks as warnings, watch the log for about a week, and only then decide whether they should trigger a cut-off.
6. **Python Pitfall**: on one Mac, `netstat` called from Homebrew Python 3.14 returned 0 lines, so the listener on `17990` looked missing. The same check worked with CLT Python 3.9 (`/Library/Developer/CommandLineTools/usr/bin/python3`). The cause is unknown. Use the CLT interpreter for the monitor and for its tests, and treat empty `netstat` output as a failed check, not as "no listener".
7. **Shared-Port IP Rejects (Clash Verge on macOS)**: the shared port must reject all three Anthropic inbound networks (`160.79.104.0/23`, `153.61.224.0/22`, `2607:6bc0::/48`) with `REJECT,no-resolve`; an older `Script.js` may miss one. Template and check command: [proxy.md](./proxy.md#shared-port-rule-order). Saving `Script.js` alone does not load it: re-activate the subscription in Clash Verge, then confirm through the local `/rules` API and check that every group still has its previous selection.
8. **Keep Secrets Out of iCloud**: `~/Documents` and `~/Desktop` may sync to iCloud. Backups of `profiles.yaml`, `clash-verge.yaml`, browser preferences or logs can contain subscription links, node credentials or account data. Store them in a non-synced folder such as `~/Library/Application Support/ClaudeGuard/` (folders `0700`, files `0600`). If copies were already synced, delete them and check **Recently Deleted** in iCloud Drive.
9. **Old PF Rules**: earlier setups may leave `pf` rules in memory. Inspect them read-only first (`sudo pfctl -sr`, `sudo pfctl -a '*' -sr`) and look for whatever loads them at startup. If they only match users or groups that no longer exist and nothing reloads them, leave them alone and check again after a reboot. Do not flush all of `pf`; macOS and other software also use it.

### Verification (Both LuLu & Vallum 6)
- Run [../scripts/macos_verify_firewall.py](../scripts/macos_verify_firewall.py) (pass `--expect-country SG`, `--browser-bin` if using Brave/Edge, and `--expect-loopback-block` when using LuLu with `allowLocalHost=false`). It runs unblocked `curl` reachability controls first so firewall blocks are never confused with generic network failures, and reports `PASS` / `FAIL` / `UNVERIFIED`.
- **Never send direct/non-17990 test traffic to Anthropic/Claude domains**: use neutral targets (`https://example.com`, `1.1.1.1`) for block tests, and verify Clash domain/IP-CIDR `REJECT` coverage statically via the local unix-socket `/rules` API.
- **Interactive Desktop & CLI checks (mandatory)**:
  - Run `claude` → `/status` to verify `/Library/Application Support/ClaudeCode/managed-settings.json` and proxy settings are active.
  - Test Claude Code sandbox enforcement (`dangerouslyDisableSandbox: true` against `https://example.com`, `127.0.0.1:7897`, `1.1.1.1:443` must fail immediately) alongside an unblocked Terminal control (`curl --noproxy '*' https://example.com` → `200`).
  - Test Claude Desktop and Claude Code CLI with `127.0.0.1:<PORT>` UP (works) and temporarily switched to `REJECT` (fails closed without direct fallback).
  - Verify `~/Library/Logs/ClaudeEgressMonitor.log` emits `OK` every 30s, and inspect live connections (`netstat -anv -p tcp` / `lsof`) while remembering that TCP snapshots are point-in-time only (use Vallum Flows Monitor / LuLu Monitor for DNS, UDP, and short-lived flows).
