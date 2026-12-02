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

### Step 4: Wipe Official App Data, CLI State & Deep System Caches
```bash
# Official Claude Desktop (Account/Org UUIDs, cowork-file-preview Trust Tokens/LocalStorage, plan history, git-shadow)
rm -rf ~/Library/Application\ Support/Claude
rm -rf ~/Library/Caches/com.anthropic.claudefordesktop*
rm -rf ~/Library/HTTPStorages/com.anthropic.claudefordesktop*
rm -f  ~/Library/Preferences/com.anthropic.claudefordesktop*.plist
rm -rf ~/Library/Saved\ Application\ State/com.anthropic.claudefordesktop*.savedState
rm -rf ~/Library/Logs/Claude

# Official Claude Code CLI (userID, telemetry/statsig IDs, projects, sessions)
rm -rf ~/.claude ~/.claude.json ~/.claude.json.backup
rm -rf ~/.local/share/claude ~/.local/state/claude ~/.cache/claude
rm -rf ~/Library/Caches/claude-cli-nodejs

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
   - Delete matching `claude`/`anthropic` rows from `Cookies` / `Network/Cookies`, `Reporting and NEL`, `History`, `Network Action Predictor`, `Shortcuts`, and prune `claude.ai` / `claude.com` / `anthropic.com` keys from `Preferences` JSON; remove any installed Claude extension (`fcoeoabgfenejglbffodgkkbkcdhcgfn`).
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
| **Blocks wrong loopback port (e.g. `7897`)** | **Yes** (when `allowLocalHost = false`) | No (`rule_allowLoopback` permits `127.0.0.1`) |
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

- **Critical Ordering Pitfall**: Vallum's default outbound rule `[2]` is `ALLOW (Quick) path=/ proto=udp ports=['53:53', '5353:5353']`. Place the `Quick` rules for `/Applications/Google Chrome Beta.app`, `/Applications/Claude.app`, and any standalone native `claude` CLI binary **at the top of outbound rules (above the `53/5353` rule)** so direct DNS and mDNS are also blocked.
- **SIP Reload Pitfall**: `it.murus.Vallum.AFW` is a SIP-protected System Extension and cannot be restarted via `sudo kill`. Editing `/Library/Application Support/Vallum/Vallum 6/vallum.conf` directly on disk will NOT take effect until imported through **Vallum Configurator → `Import/Export` → `Import...`** (requires registered Vallum license), or toggling the Network Filter / rebooting.
- **Loopback Note**: Vallum 6's `rule_allowLoopback` permits `127.0.0.1` loopback traffic (so it blocks 100% of public internet connections, while the dedicated launchers enforce `127.0.0.1:<PORT>` rather than general proxy port `7897`).

### Verification (Both LuLu & Vallum 6)
- Run [../scripts/macos_verify_firewall.py](../scripts/macos_verify_firewall.py) (pass `--expect-country SG`, `--browser-bin` if using Brave/Edge, and `--expect-loopback-block` when using LuLu with `allowLocalHost=false`). It runs unblocked `curl` reachability controls first so firewall blocks are never confused with generic network failures, and reports `PASS` / `FAIL` / `UNVERIFIED`.
- **Interactive Desktop & CLI checks (mandatory)**:
  - Run `claude` → `/status` to verify `/Library/Application Support/ClaudeCode/managed-settings.json` and proxy settings are active.
  - Test Claude Desktop and Claude Code CLI with `127.0.0.1:<PORT>` UP (works) and temporarily DOWN / switched to `REJECT` (fails closed without direct fallback).
  - Note: `lsof` only captures active TCP sockets at the sampling instant; use firewall flow monitors (Vallum Flows Monitor / LuLu Monitor) to inspect DNS, UDP, and short-lived connections.
