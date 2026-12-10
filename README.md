# claude-device-isolation

**[English](#english) | [中文](#中文)**

---

<a id="english"></a>

## English

A cross-platform **Agent Skill** for **macOS** and **Windows** that automates:

1. **Deep Trace Cleanup** — Surgically removes residual Claude/Anthropic traces (Keychain / Credential Manager, `Application Support/Claude`, `~/.claude`, `/var/folders` GPU caches, `ApplicationRecentDocuments`, Safari binary cookies with checksum recomputation, and Chrome/Edge/Firefox site data) **without wiping other websites' logins**.
2. **Official Auto-Updating Isolated Apps** — Replaces brittle custom-build wrappers with official auto-updating **Google Chrome Beta** (independent Bundle ID / DPAPI key / Keychain) + official **Claude Desktop** + **Claude Code CLI**, all locked to a dedicated local proxy port (e.g., `127.0.0.1:17990`).
3. **OS-Level Outbound Firewall Enforcement** — Locks outbound connections via **LuLu 4.x (free & open-source)** or **Vallum 6** on macOS, and **Windows Defender Firewall (WFP)** on Windows.
4. **Mandatory 3-Way Live Verification** — Verifies allowed proxy traffic (`17990`), blocked direct public outbound (`--no-proxy-server`), blocked wrong loopback port (`7897` on Windows Defender & macOS LuLu with `allowLocalHost=false`), and live `NetworkService` sockets.

### Install

#### Universal (`npx skills`) — Antigravity / Claude Code / Codex / Cursor / Gemini CLI / Windsurf

```bash
npx skills add LoganPage/claude-device-isolation
```

#### Codex (`$skill-installer`)

Send this prompt to Codex:

```text
Install the skill from https://github.com/LoganPage/claude-device-isolation/tree/main/skills/claude-device-isolation
```

#### Manual Install (Antigravity Global Skill)

```bash
git clone https://github.com/LoganPage/claude-device-isolation.git /tmp/claude-device-isolation
mkdir -p ~/.gemini/config/skills
cp -R /tmp/claude-device-isolation/skills/claude-device-isolation ~/.gemini/config/skills/
```

### Repository Structure

```text
skills/claude-device-isolation/
├── SKILL.md                           # Master cross-platform agent skill runbook
├── references/
│   ├── proxy.md                       # Clash Verge Rev (Merge.yaml + Script.js), Mihomo & Sing-box templates
│   ├── macos.md                       # macOS trace cleanup, launchers, LuLu (free) & Vallum 6 guide
│   └── windows.md                     # Windows trace cleanup, Defender + WFP lock, NRPT DNS, watchdog, verification
└── scripts/
    ├── macos_audit_claude.py          # Read-only macOS trace & browser auditor
    ├── macos_verify_firewall.py       # 3-way live macOS firewall verifier
    ├── windows_setup_firewall.ps1     # Windows one-shot setup: firewall + managed-settings merge + 3-way probe
    ├── windows_apply_firewall.ps1     # Windows Defender carve-out + persistent WFP sublayer (atomic, state file)
    ├── windows_verify_isolation.ps1   # Windows read-only invariant verifier with baseline fingerprint
    └── windows_watchdog.ps1           # Windows SYSTEM watchdog for newly updated, unbound Claude binaries
```

### Key Technical Highlights

- **Dedicated Proxy Listener + Selector Group + 17-Domain / 2-CIDR Guard**: Binds Clash Verge / Mihomo loopback listener `127.0.0.1:17990` directly to a dedicated `select` proxy group (approved target-region nodes + `REJECT`), bypassing domain-routing leaks while preserving instant GUI node switching; blocks all **17 Claude/Anthropic domains + 2 Anthropic IP CIDRs (`160.79.104.0/23`, `2607:6bc0::/48`, `no-resolve`)** on the default daily proxy port (`7897`) and rewrites upstream subscription rules to `REJECT`, verified statically via the local `/rules` socket API (zero live probes to Anthropic domains over `7897`).
- **Anti-DNS-Leak Browser Launch & macOS System DNS (`/etc/resolver/`)**: Pre-seeds an isolated Chrome Beta (or Brave/Edge for LuLu users) profile (`dns_over_https: off`, DNS prefetch disabled, WebRTC non-proxied UDP disabled, Chrome Sync disabled) and launches with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` + fail-closed proxy port check; on macOS, also pins all 17 Claude/Anthropic domains in `/etc/resolver/` to local Clash fake-ip DNS (`127.0.0.1:1055`) and Cloudflare `1.1.1.1` DoH so plaintext ISP DNS leaks never occur.
- **Claude Desktop `6.28899.6+` Pitfall Handled**: Newer Electron-based Claude Desktop refuses to start if `--host-resolver-rules` is passed on the command line (`refusing to start — a debugging or network-override switch is present`). Launchers pass only `--proxy-server`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and proxy environment variables.
- **macOS (LuLu Free or Vallum 6) + Subprocess Sandbox Lock + 30s Auto-Kill-Switch**:
  - **LuLu 4.x (Free)**: Uses Directory Rules (`/*`) with `allowDNS=false` & `allowLocalHost=false` (blocking even `127.0.0.1:7897`), and documents the Chrome vs Chrome Beta Helper signing-ID collision (`com.google.Chrome.helper` / `EQHXZ8M8AV`) with two clean fixes (use Brave/Edge or Directory Rules for both).
  - **Vallum 6 (Paid)**: Hardens Preferences (alert timeout → `30s` / `blocked` / `temporary 2 minutes`, all authentication checkboxes ON so missed alerts never write permanent Allow rules); places Chrome Beta, `/Applications/Claude.app`, and **Developer Team ID `Q6L2SF6YDW`** rules (including `49152:65535` loopback ephemeral ports for Claude Code's sandbox proxy) **above** `Ask` and `UDP 53/5353`; pairs with `managed-settings.json` `"sandbox": {"enabled": true, "allowUnsandboxedCommands": false}` to seal child processes spawned by Claude Code; documents the `NEFilterDataProvider` zero-I/O `nc -z` false-positive pitfall; and adds root-owned `egress-pin.json` launcher preflight + a 30s `LaunchAgent` monitor that auto-switches the Claude group to `REJECT` on critical anomalies. Surgical Safari `Cookies.binarycookies` cleanup preserves non-Claude cookies and recomputes Apple's 32-bit checksum.
- **Windows (Windows Defender Firewall + persistent WFP sublayer)**: Because `Block` always overrides `Allow` in WFP, uses **3 carve-out `Block` rules** in a fixed rule group (`ClaudeIsolation`) with staging + rollback, excluding only `TCP 127.0.0.1:<ProxyPort>`. Defender's own sublayer permits loopback at max weight, so a **dedicated persistent WFP sublayer** (4 filters per binary) is what actually blocks fallback to `127.0.0.1:7897`, loopback UDP and IPv6. Locks Chrome Beta, **every** Squirrel Claude Desktop binary (including the real `app-<version>\claude.exe`), MSIX Claude Desktop by **Package SID** (`DeriveAppContainerSidFromAppContainerName`), the native `claude.exe` CLI, Desktop-bundled Claude Code and IDE-extension `claude.exe`, and merges proxy settings (case-sensitively, no BOM) into the official Windows policy path `C:\Program Files\ClaudeCode\managed-settings.json`.
- **Windows DNS & auto-update gaps closed**: per-app rules cannot stop DNS (it is sent by `svchost`), so Claude namespaces go via **NRPT → Clash fake-ip DNS** — any process that bypasses the proxy gets an unroutable IP for Anthropic names. A **SYSTEM watchdog** kills newly updated, not-yet-bound Claude binaries and re-binds the firewall, backed by `PROCESS-PATH-REGEX` fallback rules and the Clash Verge system-proxy guard. A read-only **invariant verifier** with a listener/group **baseline fingerprint** is meant to run before and after every change, including changes made by AI agents.
- **Control-Verified Acceptance (`PASS` / `FAIL` / `UNVERIFIED`)**: Runs unblocked `curl` reachability controls before asserting firewall blocks, decouples read-only audits (`FOUND` / `CLEAN` / `UNVERIFIED`) from destructive account-switch wipes, and documents explicit Desktop/CLI/MCP/IDE boundaries (including Anthropic's official `processWrapper` hook).
- **Pre-Login Hygiene & Anti-Ban Notes**: Covers exit IP ASN/Fraud Score pre-checks, IPv6 leak hygiene (`dns.ipv6: false` / link-local NIC option), backing up user-authored `CLAUDE.md`/skills before wiping `~/.claude` (plus `~/.config/claude-code`, residual `ANTHROPIC_*`/`CLAUDE_*` env vars, and `stripe.com` cookies), keeping genuine client telemetry intact (no third-party subscription harnesses or antidetect/fingerprint browsers), and a quick billing/post-ban reference (iOS App Store IAP, `reportaproblem.apple.com`).

---

<a id="中文"></a>

## 中文

一个面向 **macOS** 和 **Windows** 的跨平台 **Agent Skill**，用于自动化完成以下全流程：

1. **深度精准清痕** —— 全面扫描并清理 Claude / Anthropic 残留（钥匙串 / Windows 凭据管理器、`Application Support/Claude`、`~/.claude`、`/var/folders` Metal GPU 缓存、`ApplicationRecentDocuments`、Safari 二进制 `Cookies.binarycookies` 重算校验和精准剔除、Chrome/Edge/Firefox 站点数据），**完整保留其他网站的登录态**。
2. **官方自动更新版隔离环境** —— 彻底摆脱易碎的手工“特供套壳版”，改用官方自动更新的 **Google Chrome Beta**（独立 Bundle ID / DPAPI 密钥 / 钥匙串）+ 官方原版 **Claude Desktop** + **Claude Code CLI**，统一锁定到本机固定代理端口（默认 `127.0.0.1:17990`）。
3. **系统级防火墙硬拦截** —— macOS 支持 **LuLu 4.x（免费开源）** 与 **Vallum 6（付费）** 双方案任选，Windows 使用系统自带 **Windows Defender 防火墙（WFP 内核级）**。
4. **强制三路实时验收** —— 用无头浏览器与活跃连接抓包验证：指定代理端口（`17990`）放行、公网直连（`--no-proxy-server`）被硬拦截、错误回环端口（Windows Defender 与 macOS LuLu 关 `allowLocalHost` 下连 `7897` 也能拦死），以及 `NetworkService` 连接 100% 指向目标端口。

### 安装方法

#### 通用一键安装（支持 Antigravity / Claude Code / Codex / Cursor / Gemini CLI / Windsurf）

```bash
npx skills add LoganPage/claude-device-isolation
```

#### Codex（`$skill-installer`）直接安装并执行

直接把下面这段话发给 Codex：

```text
Install the skill from https://github.com/LoganPage/claude-device-isolation/tree/main/skills/claude-device-isolation
```

#### 手动安装为 Antigravity 全局 Skill

```bash
git clone https://github.com/LoganPage/claude-device-isolation.git /tmp/claude-device-isolation
mkdir -p ~/.gemini/config/skills
cp -R /tmp/claude-device-isolation/skills/claude-device-isolation ~/.gemini/config/skills/
```

### 目录结构

```text
skills/claude-device-isolation/
├── SKILL.md                           # 跨平台主执行手册（Agent Skill 入口）
├── references/
│   ├── proxy.md                       # 代理软件规则完整模板（Clash Verge Rev Merge.yaml + Script.js / Mihomo / Sing-box）
│   ├── macos.md                       # macOS 深度清痕、启动器、LuLu（免费）与 Vallum 6 详细指南
│   └── windows.md                     # Windows 深度清痕、Defender + WFP 锁定、NRPT 防 DNS 泄漏、看门狗与验收指南
└── scripts/
    ├── macos_audit_claude.py          # macOS 只读残留与浏览器审计脚本
    ├── macos_verify_firewall.py       # macOS 三路实时防火墙验收脚本
    ├── windows_setup_firewall.ps1     # Windows 一键部署：防火墙 + managed-settings 合并 + 三路验收
    ├── windows_apply_firewall.ps1     # Windows Defender 挖空规则 + 持久化 WFP 子层（原子替换、状态文件）
    ├── windows_verify_isolation.ps1   # Windows 只读不变量验收（含基线指纹）
    └── windows_watchdog.ps1           # Windows SYSTEM 看门狗：拦截自动更新后未绑定的新版 Claude
```

### 核心技术亮点（避坑总结）

- **独立代理监听端口 + 专属策略组 + 17 域名 / 2 IP 段全局防漏**：将 Clash Verge / Mihomo 回环监听 `127.0.0.1:17990` 直接绑定到专属 `select` 策略组（仅包含核准区域节点 + `REJECT`），绕过域名分流表杜绝漏域名的同时保留面板一键切节点能力；默认日常端口（`7897`）通过 `Script.js` 将全部 **17 个 Claude/Anthropic 域名与 2 个 Anthropic IP 段（`160.79.104.0/23`、`2607:6bc0::/48`，`no-resolve`）** 统一改写为 `REJECT`，并通过本地 `/rules` 接口做静态校验（严禁对 Anthropic 域名做非 17990 探测）。
- **彻底防 DNS 泄漏（浏览器 + macOS `/etc/resolver/`）**：专用浏览器（`Google Chrome Beta`，或 macOS LuLu 免费方案下推荐 `Brave`/`Edge`）使用独立 `--user-data-dir`，预置关闭 DoH、关闭 DNS 预解析、禁用非代理 WebRTC UDP、禁用 Chrome 账号同步；启动前自动探测代理端口存活（不通即拒启），并传入 `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` 堵死系统 `mDNSResponder` 代查；macOS 上还可通过 `/etc/resolver/` 将全部 17 个 Claude 域名接管到本地 Clash fake-ip DNS（`127.0.0.1:1055`）并单走 Cloudflare `1.1.1.1` DoH，彻底消除明文运营商 DNS 泄漏。
- **避开新版 Claude 桌面端（`6.28899.6+`）拒启坑**：新版 Electron Claude 桌面端一旦检测到 `--host-resolver-rules` 会直接退出报错（`refusing to start — a debugging or network-override switch is present`）；桌面端启动器只传 `--proxy-server`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与代理环境变量（macOS 上必须通过 `open -a --env ... --args ...` 拉起）。
- **macOS（LuLu 免费版 / Vallum 6 任选）+ 子进程沙箱硬锁 + 30 秒自动切断监控**：
  - **LuLu 4.x（免费开源）**：关闭 `Allow DNS Traffic` 和 `Allow Localhost`（连 `127.0.0.1:7897` 都能一起拦截），使用目录规则（`/*`）覆盖自动更新与子进程；并重点说明了 Chrome 与 Chrome Beta 的 Helper 共享签名 ID（`com.google.Chrome.helper` / `EQHXZ8M8AV`）的撞车坑及两种解法（改用 Brave/Edge，或把两个浏览器都改成目录规则）。
  - **Vallum 6（付费）**：必须先加固 Preferences（提醒超时改为 `30s` / `blocked` / `temporary 2 minutes`，并勾选全部认证保护，避免超时自动写永久放行）；将 Chrome Beta、`/Applications/Claude.app` 与 **Developer Team ID `Q6L2SF6YDW`**（含 `49152:65535` 回环高端口以兼容 Claude Code 沙箱代理）全部置顶在 `Ask` 和 `UDP 53/5353` 之前；配合 `managed-settings.json` 中的 `"sandbox": {"enabled": true, "allowUnsandboxedCommands": false}` 锁死 Claude Code 子进程；记录了 `NEFilterDataProvider` 下 `nc -z` 零 I/O 假阳性坑点；并补充了 `root` 属主 `egress-pin.json` 启动前出口校验与 30 秒 `LaunchAgent` 巡检异常自动切 `REJECT`。Safari 清理支持解析二进制 `Cookies.binarycookies` 仅剔除 Claude/Anthropic 域并重算 Apple 官方校验和。
- **Windows（Windows Defender 防火墙 + 持久化 WFP 子层）**：由于 WFP 中 `Block` 永远优先于 `Allow`，采用固定规则组（`ClaudeIsolation`）+ 预检暂存与失败回滚机制部署 **3 条挖空 `Block` 规则**仅留出 `TCP 127.0.0.1:<端口>`。Defender 自身子层以最高权重放行环回流量，因此真正拦住误连 `127.0.0.1:7897`、环回 UDP 与 IPv6 的是**自建持久化 WFP 子层**（每个程序 4 条过滤器）。覆盖 Chrome Beta、Squirrel 版 Claude Desktop 的**全部**程序（包括真正联网的 `app-<版本>\claude.exe`）、MSIX 版 Claude Desktop（按 `DeriveAppContainerSidFromAppContainerName` 转 **Package SID** 绑定，更新不失效）、原生 `claude.exe` CLI、桌面端自带的 Claude Code 与 IDE 扩展内置 `claude.exe`，并将代理配置（区分大小写、无 BOM）备份合并写入官方 Windows 路径 `C:\Program Files\ClaudeCode\managed-settings.json`。
- **Windows 堵住 DNS 与自动更新空窗**：按程序的防火墙规则拦不住由 `svchost` 代发的 DNS 查询，因此把 Claude 域名通过 **NRPT 交给 Clash fake-ip DNS**，任何绕过代理的进程解析 Anthropic 域名只能拿到不可路由的假 IP；**SYSTEM 看门狗**结束自动更新后尚未绑定的新版 Claude 并重绑防火墙，配合 `PROCESS-PATH-REGEX` 兜底规则与 Clash Verge 系统代理守卫；**只读不变量验收脚本**带监听/策略组**基线指纹**，任何改动（包括 AI 代理做的改动）前后都要跑。
- **带对照组的可信验收（`PASS` / `FAIL` / `UNVERIFIED`）**：先跑未拦截 `curl` 对照组确认目标本身可达，再判定浏览器拦截生效，杜绝把普通超时/断网误判为防火墙拦截；将只读审计（明确区分未发现与未检查）与破坏性清痕解耦，并明确标注 Desktop / CLI / MCP 子进程 / IDE 宿主边界与官方 `processWrapper` 用途。
- **上号前自检与避坑速查**：补充出口 IP 的 ASN / 欺诈分预检、IPv6 防旁路建议（`dns.ipv6: false` / 网卡 Link-local）、清痕前备份自写 `CLAUDE.md`/skills/MCP 及补扫 `~/.config/claude-code`、`ANTHROPIC_*`/`CLAUDE_*` 环境变量与 `stripe.com` Cookie、保留原版客户端标准 telemetry（勿用第三方套壳消耗订阅或指纹浏览器），以及注册/订阅（iOS 内购）/申诉退款简要参考。

---

## License

MIT
