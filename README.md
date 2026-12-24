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

### Updating

Installed copies do not update themselves. From version `2026.12.22`, the skill asks the AI to compare versions before use and to tell you when a newer one exists. It never updates on its own. If your copy is older than that, update once by hand to get this check.

1. Back up any files you changed; updating may overwrite them.
2. Update the way you installed: for `npx skills`, run `npx skills check`, then `npx skills update claude-device-isolation`; for Codex, ask it to reinstall from the same link and replace the old copy; for a manual install, run:
   ```bash
   tmp=$(mktemp -d) && git clone --depth 1 https://github.com/LoganPage/claude-device-isolation.git "$tmp/repo" && cp -R "$tmp/repo/skills/claude-device-isolation" ~/.gemini/config/skills/
   ```
3. Start a new conversation and ask the AI to review your existing setup against the new version. Updating the skill does not change protection that is already installed.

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
    ├── windows_apply_firewall.ps1     # Windows Defender carve-out + persistent WFP sublayer (WFP transaction, state file)
    ├── windows_verify_isolation.ps1   # Windows verifier with live probes and optional baseline writes
    └── windows_watchdog.ps1           # Windows SYSTEM watchdog for newly updated, unbound Claude binaries
```

### Key Technical Highlights

- **Dedicated proxy and shared-port guards.** Keep the dedicated listener on approved exits or `REJECT`. The Windows [shared-port rules](skills/claude-device-isolation/references/proxy.md#shared-port-rule-order) put ten process rejects first, then block two domain suffixes and three exact hosts on the daily port only (default `7897`). The 17 DNS suffixes and [three Anthropic inbound networks](https://platform.claude.com/docs/en/api/ip-addresses) stay unchanged.
- **Anti-DNS-Leak Browser Launch & macOS System DNS (`/etc/resolver/`)**: Pre-seeds an isolated Chrome Beta (or Brave/Edge for LuLu users) profile (`dns_over_https: off`, DNS prefetch disabled, WebRTC non-proxied UDP disabled, Chrome Sync disabled) and launches with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` + fail-closed proxy port check; on macOS, also pins all 17 Claude/Anthropic domains in `/etc/resolver/` to local Clash fake-ip DNS (`127.0.0.1:1055`) and Cloudflare `1.1.1.1` DoH so plaintext ISP DNS leaks never occur.
- **Claude Desktop `6.28899.6+` Pitfall Handled**: Newer Electron-based Claude Desktop refuses to start if `--host-resolver-rules` is passed on the command line (`refusing to start — a debugging or network-override switch is present`). Launchers pass only `--proxy-server`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and proxy environment variables.
- **macOS (LuLu Free or Vallum 6) + Subprocess Sandbox Lock + 30s Auto-Kill-Switch**:
  - **LuLu 4.x (Free)**: Uses Directory Rules (`/*`) with `allowDNS=false` & `allowLocalHost=false` (blocking even `127.0.0.1:7897`), and documents the Chrome vs Chrome Beta Helper signing-ID collision (`com.google.Chrome.helper` / `EQHXZ8M8AV`) with two clean fixes (use Brave/Edge or Directory Rules for both).
  - **Vallum 6 (Paid)**: Hardens Preferences (alert timeout → `30s` / `blocked` / `temporary 2 minutes`, all authentication checkboxes ON so missed alerts never write permanent Allow rules); places Chrome Beta, `/Applications/Claude.app`, and **Developer Team ID `Q6L2SF6YDW`** rules (including `49152:65535` loopback ephemeral ports for Claude Code's sandbox proxy) **above** `Ask` and `UDP 53/5353`; pairs with `managed-settings.json` `"sandbox": {"enabled": true, "allowUnsandboxedCommands": false}` to seal child processes spawned by Claude Code; documents the `NEFilterDataProvider` zero-I/O `nc -z` false-positive pitfall; and adds root-owned `egress-pin.json` launcher preflight + a 30s `LaunchAgent` monitor that auto-switches the Claude group to `REJECT` on critical anomalies. Surgical Safari `Cookies.binarycookies` cleanup preserves non-Claude cookies and recomputes Apple's 32-bit checksum.
- **Windows firewall.** The bundled scripts apply Defender rules and four persistent WFP filters per discovered executable. Check the actual inventory, including the installed package identity and versioned IDE binaries. Review [coverage and deployment precautions](skills/claude-device-isolation/references/windows.md#phase-3-windows-defender-firewall--persistent-wfp-sublayer) before replacing a customized installation.
- **Child processes and updates.** A watchdog reacts after process creation. NRPT covers queries sent through the Windows resolver. A child that ignores the proxy and uses a cached address or its own DNS can still connect to an uncovered CDN. See [Windows child-process isolation](skills/claude-device-isolation/references/windows.md#child-process-isolation) for the optional direct-IP block and the tests needed to claim stronger coverage.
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

### 更新方法

已安装的 skill 不会自动更新。从 `2026.12.22` 版起，AI 使用前会先比较版本，发现新版会提醒你，但不会自行更新。更早的版本没有这项检查，需要先手动更新一次。

1. 自己改过的文件先备份，更新可能会覆盖它们。
2. 按当初的安装方式更新：用 `npx skills` 安装的，先运行 `npx skills check`，再运行 `npx skills update claude-device-isolation`；用 Codex 安装的，让它从同一链接重新安装并替换旧版；手动安装的运行：
   ```bash
   tmp=$(mktemp -d) && git clone --depth 1 https://github.com/LoganPage/claude-device-isolation.git "$tmp/repo" && cp -R "$tmp/repo/skills/claude-device-isolation" ~/.gemini/config/skills/
   ```
3. 新开一个对话，让 AI 按新版检查现有配置。更新 skill 不会改变已经装好的防护。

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
    ├── windows_apply_firewall.ps1     # Windows Defender 挖空规则 + 持久化 WFP 子层（WFP 事务、状态文件）
    ├── windows_verify_isolation.ps1   # Windows 联网验收（可选写入基线）
    └── windows_watchdog.ps1           # Windows SYSTEM 看门狗：拦截自动更新后未绑定的新版 Claude
```

### 核心技术亮点（避坑总结）

- **专用代理与共享端口防护**。专用监听只使用已核准的出口或 `REJECT`。Windows [共享端口规则](skills/claude-device-isolation/references/proxy.md#shared-port-rule-order)保留前 10 条进程拦截规则，随后仅在日常代理端口（默认 `7897`）拦截 2 个域名及其子域和 3 个指定主机。原有 17 项 DNS 清单和 [Anthropic 公布的三个入站网段](https://platform.claude.com/docs/en/api/ip-addresses)保持不变。
- **彻底防 DNS 泄漏（浏览器 + macOS `/etc/resolver/`）**：专用浏览器（`Google Chrome Beta`，或 macOS LuLu 免费方案下推荐 `Brave`/`Edge`）使用独立 `--user-data-dir`，预置关闭 DoH、关闭 DNS 预解析、禁用非代理 WebRTC UDP、禁用 Chrome 账号同步；启动前自动探测代理端口存活（不通即拒启），并传入 `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` 堵死系统 `mDNSResponder` 代查；macOS 上还可通过 `/etc/resolver/` 将全部 17 个 Claude 域名接管到本地 Clash fake-ip DNS（`127.0.0.1:1055`）并单走 Cloudflare `1.1.1.1` DoH，彻底消除明文运营商 DNS 泄漏。
- **避开新版 Claude 桌面端（`6.28899.6+`）拒启坑**：新版 Electron Claude 桌面端一旦检测到 `--host-resolver-rules` 会直接退出报错（`refusing to start — a debugging or network-override switch is present`）；桌面端启动器只传 `--proxy-server`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与代理环境变量（macOS 上必须通过 `open -a --env ... --args ...` 拉起）。
- **macOS（LuLu 免费版 / Vallum 6 任选）+ 子进程沙箱硬锁 + 30 秒自动切断监控**：
  - **LuLu 4.x（免费开源）**：关闭 `Allow DNS Traffic` 和 `Allow Localhost`（连 `127.0.0.1:7897` 都能一起拦截），使用目录规则（`/*`）覆盖自动更新与子进程；并重点说明了 Chrome 与 Chrome Beta 的 Helper 共享签名 ID（`com.google.Chrome.helper` / `EQHXZ8M8AV`）的撞车坑及两种解法（改用 Brave/Edge，或把两个浏览器都改成目录规则）。
  - **Vallum 6（付费）**：必须先加固 Preferences（提醒超时改为 `30s` / `blocked` / `temporary 2 minutes`，并勾选全部认证保护，避免超时自动写永久放行）；将 Chrome Beta、`/Applications/Claude.app` 与 **Developer Team ID `Q6L2SF6YDW`**（含 `49152:65535` 回环高端口以兼容 Claude Code 沙箱代理）全部置顶在 `Ask` 和 `UDP 53/5353` 之前；配合 `managed-settings.json` 中的 `"sandbox": {"enabled": true, "allowUnsandboxedCommands": false}` 锁死 Claude Code 子进程；记录了 `NEFilterDataProvider` 下 `nc -z` 零 I/O 假阳性坑点；并补充了 `root` 属主 `egress-pin.json` 启动前出口校验与 30 秒 `LaunchAgent` 巡检异常自动切 `REJECT`。Safari 清理支持解析二进制 `Cookies.binarycookies` 仅剔除 Claude/Anthropic 域并重算 Apple 官方校验和。
- **Windows 防火墙**。仓库脚本为发现的程序部署 Defender 规则和每个路径 4 条持久化 WFP 过滤器。请核对实际程序清单、商店包身份和 IDE 扩展版本路径。已有定制防护的机器应先阅读 [Windows 部署注意事项](skills/claude-device-isolation/references/windows.md#phase-3-windows-defender-firewall--persistent-wfp-sublayer)。
- **子进程与自动更新**。看门狗在进程启动后才响应，NRPT 只约束经过 Windows 解析器的查询。子进程若忽略代理，使用缓存地址或自带 DNS，仍可能直连未覆盖的 CDN。详见[子进程隔离](skills/claude-device-isolation/references/windows.md#child-process-isolation)中的网段拦截和验收方法。
- **带对照组的可信验收（`PASS` / `FAIL` / `UNVERIFIED`）**：先跑未拦截 `curl` 对照组确认目标本身可达，再判定浏览器拦截生效，杜绝把普通超时/断网误判为防火墙拦截；将只读审计（明确区分未发现与未检查）与破坏性清痕解耦，并明确标注 Desktop / CLI / MCP 子进程 / IDE 宿主边界与官方 `processWrapper` 用途。
- **上号前自检与避坑速查**：补充出口 IP 的 ASN / 欺诈分预检、IPv6 防旁路建议（`dns.ipv6: false` / 网卡 Link-local）、清痕前备份自写 `CLAUDE.md`/skills/MCP 及补扫 `~/.config/claude-code`、`ANTHROPIC_*`/`CLAUDE_*` 环境变量与 `stripe.com` Cookie、保留原版客户端标准 telemetry（勿用第三方套壳消耗订阅或指纹浏览器），以及注册/订阅（iOS 内购）/申诉退款简要参考。

---

## License

MIT
