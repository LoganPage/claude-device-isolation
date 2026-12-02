# macOS Runbook: Trace Cleanup, Launchers & Firewall (LuLu Free / Vallum 6)

## Phase 1: Complete Read-Only Audit & Trace Cleanup

Run [../scripts/macos_audit_claude.py](../scripts/macos_audit_claude.py) first. Always separate **pure Claude remnants** from user backups or firewall infrastructure before deleting.

### Commonly Missed macOS Traces
1. **Keychain**:
   - `login.keychain-db`: `Claude Safe Storage`, `Claude Code-credentials`, `claude-code`, `com.anthropic.claudefordesktop`. Verify via `security dump-keychain` (metadata only, never print secrets).
   - **Blind spot**: iCloud Keychain / macOS Passwords app (Data Protection Keychain) cannot be read by `security`; always instruct the user to manually search `claude` and `anthropic` in the Passwords app and Keychain Access (Local Items / iCloud).
2. **Official App & CLI Directories**:
   - `~/Library/Application Support/Claude/` (contains account/org UUID dirs under `local-agent-mode-sessions/`, `claude-code-sessions/`, `Partitions/cowork-file-preview/` with `Trust Tokens` & `Local Storage`, `plan-usage-history.json`, `git-shadow/`).
   - `~/.claude/`, `~/.claude.json`, `~/.claude.json.backup`, `~/.local/share/claude`, `~/.local/state/claude`, `~/.cache/claude`.
   - `~/Library/Caches/com.anthropic.claudefordesktop*`, `~/Library/Caches/claude-cli-nodejs`, `~/Library/HTTPStorages/com.anthropic.claudefordesktop*`, `~/Library/Preferences/com.anthropic.claudefordesktop*.plist`, `~/Library/Saved Application State/com.anthropic.claudefordesktop*.savedState`, `~/Library/Logs/Claude`.
3. **Deep System Caches (Almost Always Missed)**:
   - `$(getconf DARWIN_USER_CACHE_DIR)/com.anthropic.claudefordesktop` and `.helper` (Metal GPU caches).
   - `$(getconf DARWIN_USER_TEMP_DIR)/_private_tmp_claude-*` and `/private/tmp/claude-*`.
   - `~/Library/Application Support/CrashReporter/Claude*.plist`.
   - `~/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.anthropic.claudefordesktop.sfl*` (requires Full Disk Access).
   - Flush preference memory cache after deleting plists: `killall cfprefsd`.
4. **Regular Browsers (Surgical Cleanup — Preserves Other Sites)** *(requires Full Disk Access)*:
   - **Safari** (often hides `anthropic-device-id`, `ajs_anonymous_id`, `cf_clearance`, `__cf_bm`):
     - Quit Safari and stop `com.apple.Safari.History` and `nsurlstoraged`.
     - Parse `~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies`, drop ONLY cookies whose domain matches `claude` or `anthropic`, rebuild pages, recompute the big-endian 32-bit checksum (`sum(page[0::4]) & 0xFFFFFFFF` across all pages), preserve the trailing Apple policy `bplist00` after the 4-byte checksum, and atomically replace.
     - Walk `~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData` and delete any hash directory whose `origin` file contains `claude.ai` or `anthropic.com`.
     - Delete matching `claude.ai`/`anthropic.com` rows from `~/Library/Safari/History.db` (`history_visits` + `history_items` + `history_tombstones`), then `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;`.
   - **Google Chrome / Edge / Brave** (gracefully quit browser first via `osascript`!):
     - Clean `Cookies` / `Network/Cookies` (SQLite), `Reporting and NEL`, `History`, `Network Action Predictor`, `Shortcuts`, and prune `claude.ai` / `claude.com` / `anthropic.com` keys from `Preferences` JSON.
     - Note on `Local Storage/leveldb`: byte hits in `.ldb` files may be already-deleted tombstones (`type=0x00` in the 8-byte internal key trailer) waiting for compaction; verify before touching LevelDB.
   - **Firefox**: check `cookies.sqlite`, `places.sqlite`, and `storage/default/*claude*`.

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
   - **Two rules for each directory**:
     - **Rule 1 (ALLOW proxy)**: Scope/Path = `<dir>/*`, Action = **Allow**, Remote Address = `127.0.0.1`, Remote Port = `17990`
     - **Rule 2 (BLOCK all else)**: Scope/Path = `<dir>/*`, Action = **Block**, Remote Address = `^.*$` (**Regex checked**), Remote Port = `*`
   - *(Tip: After adding rules, check that no duplicate wildcard `Allow *:*` rule exists for `com.anthropic.claudefordesktop*` or the dedicated browser.)*

### Option B: Vallum 6 (Paid, $15)

- **Critical Ordering Pitfall**: Vallum's default outbound rule `[2]` is `ALLOW (Quick) path=/ proto=udp ports=['53:53', '5353:5353']`. Place the 4 `Quick` rules for `/Applications/Google Chrome Beta.app` and `/Applications/Claude.app` **at indices `0..3` (above the `53/5353` rule)** so direct DNS and mDNS are also blocked.
- **SIP Reload Pitfall**: `it.murus.Vallum.AFW` is a SIP-protected System Extension and cannot be restarted via `sudo kill`. Editing `/Library/Application Support/Vallum/Vallum 6/vallum.conf` directly on disk will NOT take effect until imported through **Vallum Configurator → `Import/Export` → `Import...`** (requires registered Vallum license), or toggling the Network Filter / rebooting.
- **Loopback Note**: Vallum 6's `rule_allowLoopback` permits `127.0.0.1` loopback traffic (so it blocks 100% of public internet connections, while the dedicated launchers enforce `127.0.0.1:<PORT>` rather than general proxy port `7897`).

### Verification (Both LuLu & Vallum 6)
- Run [../scripts/macos_verify_firewall.py](../scripts/macos_verify_firewall.py) (pass `--browser-bin "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"` if using Brave/Edge with LuLu).
