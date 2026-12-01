# macOS Runbook: Trace Cleanup, Launchers & Vallum 6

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

## Phase 3: Vallum 6 Firewall Rules

- **Critical Ordering Pitfall**: Vallum's default outbound rule `[2]` is `ALLOW (Quick) path=/ proto=udp ports=['53:53', '5353:5353']`. Place the 4 `Quick` rules for `/Applications/Google Chrome Beta.app` and `/Applications/Claude.app` **at indices `0..3` (above the `53/5353` rule)** so direct DNS and mDNS are also blocked.
- **SIP Reload Pitfall**: `it.murus.Vallum.AFW` is a SIP-protected System Extension and cannot be restarted via `sudo kill`. Editing `/Library/Application Support/Vallum/Vallum 6/vallum.conf` directly on disk will NOT take effect until imported through **Vallum Configurator → `Import/Export` → `Import...`** (requires registered Vallum license), or toggling the Network Filter / rebooting.
- **Loopback Note**: Vallum 6's `rule_allowLoopback` permits `127.0.0.1` loopback traffic (so it blocks 100% of public internet connections, while the dedicated launchers enforce `127.0.0.1:<PORT>` rather than general proxy port `7897`).
- **Verification**: Run [../scripts/macos_verify_firewall.py](../scripts/macos_verify_firewall.py).
