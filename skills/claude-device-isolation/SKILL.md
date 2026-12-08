---
name: claude-device-isolation
description: >-
  Clean residual Claude/Anthropic traces and set up isolated, anti-DNS-leak Claude environments
  (official auto-updating Google Chrome Beta / Brave / Edge, official Claude Desktop, Claude Code CLI)
  locked to a dedicated local proxy port with OS-level firewall enforcement on macOS (LuLu free or
  Vallum 6) and Windows (Windows Defender Firewall). 跨平台（macOS / Windows）彻底清除 Claude 痕迹
  （钥匙串、浏览器 Cookie、系统缓存）、摆脱旧特供版、配置独立防 DNS 泄漏浏览器与桌面启动器、
  macOS LuLu（免费开源）/ Vallum 6 或 Windows Defender 防火墙出站锁死及三路实测验收。
  Use when the user asks to wipe Claude traces/cookies/keychain, migrate off legacy custom-build
  Claude wrappers, configure isolated Claude browsers/launchers, lock Claude outbound traffic with
  LuLu, Vallum 6, or Windows Defender Firewall, or verify anti-leak setup.
---

# Claude Device Isolation & Trace Cleanup (macOS & Windows)
# Claude 跨平台设备隔离、深度清痕与防火墙锁定指南

End-to-end procedure for (1) from-scratch **clean-slate trace wiping** after an account ban / before logging into a new Claude account (without breaking unrelated websites), (2) deploying clean official auto-updating apps instead of legacy custom-build wrappers, (3) enforcing firewall-level outbound locking to a dedicated local proxy port (default `127.0.0.1:17990`), and (4) running mandatory 3-way live verification.

用于端到端完成：（1）**上一个 Claude 账号被封后、为新号创造彻底干净环境的全量清痕**（从退登/卸载/清钥匙串与凭据管理器/清设备指纹 Cookie 与深层缓存，且不伤其他网站登录态）；（2）用官方自动更新版应用替代旧特供套壳版；（3）通过系统级防火墙将出站流量锁死到本机固定代理端口（默认 `127.0.0.1:17990`）；（4）强制执行三路实时通断验收。

## Workflows (Decoupled — Always Start Read-Only) / 分离工作流（默认只读起步）

Never mix routine isolation setup with destructive session/credential deletion without explicit user confirmation:
1. **Workflow A — Read-Only Audit (Default Entry)**: Run the auditor first and clearly separate **`FOUND`**, **`CLEAN`**, and **`UNVERIFIED`** (e.g., TCC-blocked paths, DB read errors, or iCloud Passwords app).
2. **Workflow B — Destructive Clean-Slate Wipe (Opt-In Only)**: Only when preparing for a new account after a ban/account switch and explicitly confirmed by the user; wipes credentials, UUIDs, browser cookies, and caches while preserving user work backups and non-Claude websites.
3. **Workflow C — Proxy, Isolated Launchers, Firewall & Live Verification**: Configure proxy listener + isolated apps + OS firewall + control-verified acceptance tests.

## Core Architecture / 核心架构（跨平台通用）

0. **Proxy Layer — Clash Verge / Mihomo Dedicated Listener + Selector Group / 代理层：独立监听端口 + 专属策略组**
   - Do **not** rely on domain-suffix routing rules alone (new Anthropic/Claude domains, OAuth, CDNs, or MCP endpoints can slip through). / 不要只靠枚举域名分流（新域名、CDN、OAuth 回调容易漏网）。
   - Create a dedicated `select` proxy group containing **only approved target-region nodes + `REJECT`** (e.g., `Claude-Dedicated-Group`), and bind a dedicated loopback HTTP listener in Clash Verge Global Merge (`Merge.yaml`) directly to that group:
     ```yaml
     listeners:
       - name: Claude-Dedicated
         type: http
         listen: 127.0.0.1
         port: 17990
         proxy: "Claude-Dedicated-Group"
     ```
   - Mihomo listener-level `proxy:` bypasses the global rule table so **100% of traffic sent to `127.0.0.1:17990`** exits via the selected node in `Claude-Dedicated-Group` regardless of domain or daily proxy switching, while allowing instant GUI node switching (or `REJECT` kill-switch) without touching launchers or firewall rules. / `listeners.proxy` 直接绕过全局规则表，发往 `17990` 的全部流量均走专属策略组选定节点，不受日常切节点影响，同时仍可在面板一键切换备用节点或 `REJECT` 断流。
   - *(Optional guard)* On the default daily proxy port (e.g., `7897`), add `DOMAIN-SUFFIX` → `REJECT` rules for `claude.ai`, `claude.com`, `anthropic.com`, `claude.app`, `claudeusercontent.com`, `claudemcpcontent.com` in Global Script (`Script.js`) so regular browsers can never accidentally open Claude on a wrong node.
   - **Full proxy templates & exact macOS/Windows paths (Clash Verge Rev / Mihomo / Sing-box)**: see [references/proxy.md](./references/proxy.md).

1. **Dedicated Browser — Official Auto-Updating Isolated Browser / 专用隔离浏览器**
   - Never reuse a secondary Profile inside regular `Google Chrome` (profiles share the main process, so proxy/DNS flags are ignored when Chrome is running, and firewalls cannot isolate a single profile). / 切勿只用日常 Chrome 的多 Profile（共享主进程导致启动参数失效且防火墙无法单独封锁）。
   - **Recommended choice**: `Google Chrome Beta` (independent binary path, Bundle ID, DPAPI key, Keychain `Chrome Beta Safe Storage`, and official auto-updates).
   - **⚠️ macOS LuLu collision note**: `Google Chrome Beta`'s Helper binary shares signing ID `com.google.Chrome.helper` (`EQHXZ8M8AV`) with regular `Google Chrome`. When using **LuLu (free)** on macOS alongside daily Google Chrome, either pick a different Chromium vendor (**Brave** / **Microsoft Edge**) for zero signing-ID collision, or switch **both** Chrome and Chrome Beta to LuLu Directory Rules (`/*`) and remove the shared signing-ID rule. See [references/macos.md](./references/macos.md).
   - Launch via a fail-closed wrapper (checks `127.0.0.1:<PROXY_PORT>` is listening before launch) with:
     - `--user-data-dir=<ISOLATED_PROFILE_DIR>` (pre-seeded with DoH off, DNS prefetch off, WebRTC non-proxied UDP disabled, Chrome Sync disabled)
     - `--proxy-server="http://127.0.0.1:<PROXY_PORT>"`
     - `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` (blocks OS resolver / `mDNSResponder` DNS leaks while preserving local OAuth callbacks)
     - `--disable-quic`
     - `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
2. **Claude Desktop — Official App + Fail-Closed Launcher / 官方原版桌面端**
   - Install the official `Claude` desktop app normally (auto-updates work cleanly).
   - **Critical pitfall (Claude Desktop `6.28899.6+` / Electron 45+) / 关键避坑**：Passing `--host-resolver-rules` on the command line causes Claude Desktop to exit immediately (`Claude: refusing to start — a debugging or network-override switch is present on the command line`). / 严禁给新版 Claude 桌面端传 `--host-resolver-rules`，否则会触发安全校验直接退出。
   - Pass **only** `--proxy-server="http://127.0.0.1:<PROXY_PORT>"`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, plus proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY=127.0.0.1,localhost`, `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`).
3. **Claude Code CLI — System-Level `managed-settings.json` & Child-Process Boundary / 系统级托管配置与子进程边界**
   - **macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`
   - **Windows**: **`C:\Program Files\ClaudeCode\managed-settings.json`** (drop-ins: `C:\Program Files\ClaudeCode\managed-settings.d\*.json`). *Do NOT write to deprecated `C:\ProgramData\ClaudeCode\managed-settings.json` (no longer read by current Claude Code).*
   - Merge `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (upper & lower case) → `http://127.0.0.1:<PROXY_PORT>`, `NO_PROXY=127.0.0.1,localhost`, and `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1` after backing up any existing file. Verify the active policy inside Claude Code CLI with `/status`.
   - **`processWrapper` & subprocess boundary**: Only remove a **broken/uninstalled** legacy wrapper path (e.g., removed `group-launcher`). Note that `processWrapper` is Anthropic's official macOS/Linux setting for wrapping Claude Code background/child processes with network controls. Lock standalone native `claude` CLI binaries in the firewall as well, and explicitly audit **MCP child processes, IDE hosts, and Node-hosted CLIs** separately (proxy env vars alone do not guarantee firewall isolation for arbitrary child binaries).
4. **OS Firewall Enforcement / 系统级防火墙锁死**
   - **macOS Option A — LuLu 4.x (Free & Open-Source)**: Disable `Allow DNS Traffic` (`allowDNS=false`) and `Allow Localhost` (`allowLocalHost=false`, which also blocks wrong loopback ports like `7897`!), keep `Allow Apple Programs` ON, and add **Directory Rules** (`/*`) for the dedicated browser, `/Applications/Claude.app/*`, `~/Library/Application Support/Claude/claude-code/*`, and `~/Library/Caches/com.anthropic.claudefordesktop.ShipIt/*`: `Allow 127.0.0.1:<PROXY_PORT>` + `Block ^.*$:*` (Regex). See [references/macos.md](./references/macos.md).
   - **macOS Option B — Vallum 6 (Paid, $15)**: Place `ALLOW (Quick) TCP 127.0.0.1:<PROXY_PORT>` + `BLOCK (Quick) ALL` **above** Vallum's default global `ALLOW (Quick) UDP 53/5353` rule. See [references/macos.md](./references/macos.md).
   - **Windows — Windows Defender Firewall + persistent WFP sublayer (Built-in, Free)**: Because `Block` always overrides `Allow` in WFP, do **not** write Allow + Block-All. Use **3 carve-out `Block` rules** excluding only `TCP 127.0.0.1:<PROXY_PORT>`, and bind MSIX Claude Desktop by `-Package <PackageSID>` instead of versioned `WindowsApps` paths. Defender's own sublayer **permits loopback at max weight**, so the loopback part (wrong ports like `7897`, loopback UDP, IPv6) must be enforced by a **dedicated persistent WFP sublayer** (4 filters per binary). Bind **every** Squirrel binary (`app-<version>\claude.exe` is the one that connects — not the root stub), Desktop-bundled Claude Code, and IDE-extension `claude.exe`. Windows-only extra layers: **NRPT → Clash fake-ip DNS** for Claude namespaces (per-app firewall rules cannot stop DNS sent by `svchost`), a **SYSTEM watchdog** for the auto-update gap, `PROCESS-PATH-REGEX` fallback rules, and exit-country-checking launchers in admin-only `C:\Program Files\ClaudeIsolation\`. See [references/windows.md](./references/windows.md).

## Platform Guides & Helper Scripts / 平台指南与脚本

- **Proxy configuration guide (Clash Verge Rev / Mihomo / Sing-box)**: [references/proxy.md](./references/proxy.md)
- **macOS full runbook**: [references/macos.md](./references/macos.md)
  - Read-only trace auditor: [scripts/macos_audit_claude.py](./scripts/macos_audit_claude.py)
  - Live 3-way firewall verifier: [scripts/macos_verify_firewall.py](./scripts/macos_verify_firewall.py)
- **Windows full runbook**: [references/windows.md](./references/windows.md) (threat model, firewall + WFP, DNS/NRPT, auto-update watchdog, verification, known limitations)
  - One-shot setup (firewall + managed-settings merge + 3-way probe): [scripts/windows_setup_firewall.ps1](./scripts/windows_setup_firewall.ps1)
  - Defender carve-out + persistent WFP sublayer deployment (atomic, state file): [scripts/windows_apply_firewall.ps1](./scripts/windows_apply_firewall.ps1)
  - Read-only invariant verifier with baseline fingerprint: [scripts/windows_verify_isolation.ps1](./scripts/windows_verify_isolation.ps1)
  - SYSTEM watchdog for newly updated, unbound Claude binaries: [scripts/windows_watchdog.ps1](./scripts/windows_watchdog.ps1)

## Mandatory Verification Before Declaring Done / 强制验收标准

Always distinguish **real firewall blocking** from generic network failures using unblocked control probes, and emit explicit **`PASS` / `FAIL` / `UNVERIFIED`** verdicts:
1. **Control reachability / 对照组可达性**: Verify unblocked `curl` succeeds on `127.0.0.1:<PROXY_PORT>`, `127.0.0.1:<ALT_PORT>`, and direct `https://www.apple.com/robots.txt`. If a control fails, mark the corresponding block test **`UNVERIFIED`** (never `PASS`!).
2. **Browser firewall tests / 隔离浏览器三路实测**:
   - `127.0.0.1:<PROXY_PORT>` → returns valid expected 2-letter country code (`PASS` only on exact match).
   - `--no-proxy-server` direct public outbound → fails/empty **while unblocked control succeeds** (`PASS`; timeouts are `UNVERIFIED`, never silently treated as blocked!).
   - Wrong loopback port (`127.0.0.1:7897`) → blocked on **Windows Defender** and **macOS LuLu (`allowLocalHost=false`)**; on macOS **Vallum 6**, `rule_allowLoopback` permits loopback while blocking 100% of public internet.
3. **Claude Desktop & Claude Code CLI live verification / 桌面端与 CLI 实测**:
   - Run `claude` → `/status` to confirm `managed-settings.json` is loaded from the official system path.
   - Verify Browser, Desktop, and CLI work when `127.0.0.1:<PROXY_PORT>` is UP, and **fail closed** (no direct fallback) when the proxy listener is stopped or switched to `REJECT`.
   - Inspect live connections (`lsof` / `Get-NetTCPConnection`) while remembering that TCP snapshots are point-in-time only and do not observe DNS, UDP, or short-lived flows (use firewall flow monitors for full visibility).
4. **Windows invariant audit / 防回归验收**: run `scripts/windows_verify_isolation.ps1 -ExpectCountry <CC> -SaveBaseline` once on a known-good state, then before and after **every** change (including changes made by AI agents). Any new `FAIL` (e.g. listener/group fingerprint changed, unbound running Claude binary, WFP count drift, leak probe) means roll back. Judge live probes by expected content (`loc=XX`), never by "the page returned something".
