# claude-device-isolation

Cross-platform Agent Skill for **macOS** and **Windows** to cleanly wipe residual Claude/Anthropic traces, deploy official auto-updating isolated apps (`Google Chrome Beta` + official `Claude Desktop` + `Claude Code CLI`) locked to a dedicated local proxy port, enforce OS-level outbound firewall rules (**Vallum 6** on macOS / **Windows Defender Firewall** on Windows), and run 3-way live verification.

跨平台（macOS & Windows）Agent Skill：用于彻底清理 Claude/Anthropic 残留痕迹（含钥匙串、Safari 二进制 Cookie、系统缓存）、部署官方自动更新版独立浏览器与桌面端防 DNS 泄漏启动器、配置系统级防火墙出站锁死（macOS Vallum 6 / Windows Defender 防火墙挖空规则与 MSIX Package SID），并执行三路实时通断验收。

## Install / 安装方式

### Universal (Antigravity / Claude Code / Codex / Cursor / Gemini CLI / Windsurf)

```bash
npx skills add LoganPage/claude-device-isolation
```

### Codex (`$skill-installer`)

Ask Codex directly:

```text
Install the skill from https://github.com/LoganPage/claude-device-isolation/tree/main/skills/claude-device-isolation
```

### Manual Clone (Antigravity Global Skill)

```bash
git clone https://github.com/LoganPage/claude-device-isolation.git /tmp/claude-device-isolation
mkdir -p ~/.gemini/config/skills
cp -R /tmp/claude-device-isolation/skills/claude-device-isolation ~/.gemini/config/skills/
```

## What's Included / 包含内容

```text
skills/claude-device-isolation/
├── SKILL.md                           # Master cross-platform runbook
├── references/
│   ├── macos.md                       # macOS trace cleanup, launchers & Vallum 6 guide
│   └── windows.md                     # Windows trace cleanup, MSIX SID & Defender carve-out guide
└── scripts/
    ├── macos_audit_claude.py          # Read-only macOS trace & browser auditor
    ├── macos_verify_firewall.py       # 3-way live macOS firewall verifier
    └── windows_setup_firewall.ps1     # Windows Defender Firewall carve-out + verifier script
```

## Key Highlights / 核心要点

- **Dedicated Proxy Listener + Selector Group**: Binds Clash Verge / Mihomo loopback listener `127.0.0.1:17990` directly to a dedicated `select` proxy group (approved target-region nodes + `REJECT`), bypassing domain-routing leaks while preserving instant GUI node switching; optionally blocks Claude domains (`REJECT`) on the default daily proxy port (`7897`).
- **Official Auto-Updating Apps**: Uses official `Google Chrome Beta` (independent Bundle ID / DPAPI key / Keychain) + official `Claude Desktop`, eliminating brittle custom-build wrappers.
- **Modern Claude Desktop Compatibility**: Handles the `6.28899.6+` / Electron 45+ pitfall where `--host-resolver-rules` triggers `refusing to start — a debugging or network-override switch is present on the command line`.
- **macOS (Vallum 6)**: Places `Quick` Allow/Block rules **above** Vallum's global `UDP 53/5353` rule; surgical Safari `Cookies.binarycookies` cleanup with Apple checksum recomputation.
- **Windows (Windows Defender Firewall)**: Uses 3-rule **carve-out `Block`** rules (since `Block` always overrides `Allow` in WFP), locking even wrong loopback ports (e.g., `7897`), and binds MSIX Claude Desktop by **Package SID** (`DeriveAppContainerSidFromAppContainerName`) so rules survive automatic updates.
- **Mandatory 3-Way Live Verification**: Tests allowed proxy port (`17990`), blocked wrong port (`7897`), blocked direct public outbound (`--no-proxy-server`), and live `NetworkService` sockets.

## License

MIT
