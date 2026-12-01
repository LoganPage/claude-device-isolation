---
name: claude-device-isolation
description: >-
  Clean residual Claude/Anthropic traces and set up isolated, anti-DNS-leak Claude environments
  (official auto-updating Google Chrome Beta, official Claude Desktop, Claude Code CLI) locked to
  a dedicated local proxy port with OS-level firewall enforcement on macOS (Vallum 6) and Windows
  (Windows Defender Firewall). Use when the user asks to wipe Claude traces/cookies/keychain,
  migrate off legacy custom-build Claude wrappers, configure isolated Claude browsers/launchers,
  lock Claude outbound traffic with Vallum 6 or Windows Defender Firewall, or verify anti-leak setup.
---

# Claude Device Isolation & Trace Cleanup (macOS & Windows)

End-to-end procedure for (1) surgically wiping residual Claude/Anthropic traces without breaking other sites, (2) deploying clean official auto-updating apps instead of legacy custom-build wrappers, (3) enforcing firewall-level outbound locking to a dedicated local proxy port (default `127.0.0.1:17990`), and (4) running mandatory 3-way live verification.

## Core Architecture (Cross-Platform)

1. **Dedicated Browser — Official `Google Chrome Beta`**
   - Never reuse a secondary Profile inside regular `Google Chrome` (on macOS/Windows, profiles share the main process, so `--proxy-server`/`--host-resolver-rules` are ignored if Chrome is already running, and firewalls cannot isolate one profile).
   - `Google Chrome Beta` gives an independent binary path, independent Bundle ID / DPAPI encryption key, independent Keychain (`Chrome Beta Safe Storage`), and automatic security/TLS updates.
   - Launch via a dedicated wrapper that checks `127.0.0.1:<PROXY_PORT>` is listening before launch (fail-closed) and passes:
     - `--user-data-dir=<ISOLATED_PROFILE_DIR>` (pre-seeded with DoH off, DNS prefetch off, WebRTC non-proxied UDP disabled, Chrome Sync disabled)
     - `--proxy-server="http://127.0.0.1:<PROXY_PORT>"`
     - `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost"` (blocks OS resolver / `mDNSResponder` DNS leaks while preserving local OAuth callbacks)
     - `--disable-quic`
     - `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
2. **Claude Desktop — Official App + Fail-Closed Launcher**
   - Install the official `Claude` desktop app normally (auto-updates work cleanly).
   - **Critical pitfall (Claude Desktop `6.28899.6+` / Electron 45+)**: Passing `--host-resolver-rules` on the command line causes Claude Desktop to exit immediately with:
     `Claude: refusing to start — a debugging or network-override switch is present on the command line.`
   - Pass **only** `--proxy-server="http://127.0.0.1:<PROXY_PORT>"`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, plus proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY=127.0.0.1,localhost`, `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`).
3. **Claude Code CLI — System-Level `managed-settings.json`**
   - macOS: `/Library/Application Support/ClaudeCode/managed-settings.json`
   - Windows: `C:\ProgramData\ClaudeCode\managed-settings.json`
   - Pin `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (upper & lower case) to `http://127.0.0.1:<PROXY_PORT>`, `NO_PROXY=127.0.0.1,localhost`, and `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`. Remove legacy `processWrapper` / `group-launcher` keys when migrating off old custom-gate setups.
4. **OS Firewall Enforcement**
   - **macOS (Vallum 6)**: Place `ALLOW (Quick) TCP 127.0.0.1:<PROXY_PORT>` + `BLOCK (Quick) ALL` **above** Vallum's default global `ALLOW (Quick) UDP 53/5353` rule. See [references/macos.md](./references/macos.md).
   - **Windows (Windows Defender Firewall)**: Because `Block` always overrides `Allow`, do **not** write Allow + Block-All. Use **carve-out Block rules** excluding only `127.0.0.1` and `TCP <PROXY_PORT>`, and bind MSIX Claude Desktop by `-Package <PackageSID>` instead of versioned `WindowsApps` paths. See [references/windows.md](./references/windows.md).

## Platform Guides & Helper Scripts

- **macOS full runbook**: [references/macos.md](./references/macos.md)
  - Read-only trace auditor: [scripts/macos_audit_claude.py](./scripts/macos_audit_claude.py)
  - Live 3-way firewall verifier: [scripts/macos_verify_firewall.py](./scripts/macos_verify_firewall.py)
- **Windows full runbook**: [references/windows.md](./references/windows.md)
  - Defender Firewall carve-out + verifier script: [scripts/windows_setup_firewall.ps1](./scripts/windows_setup_firewall.ps1)

## Mandatory Verification Before Declaring Done

Always verify with live tests (never rely on config files alone):
1. **Allow test**: Headless `Google Chrome Beta` with `--proxy-server=http://127.0.0.1:<PROXY_PORT>` fetching `https://ipinfo.io/country` returns the expected target country (e.g., `SG`).
2. **Direct block test**: Headless `Google Chrome Beta` with `--no-proxy-server` fetching `https://1.1.1.1/cdn-cgi/trace` and `https://www.apple.com/robots.txt` is **hard-blocked** (empty / failure).
3. **Wrong loopback port test** (Windows Defender enforces this too; macOS Vallum 6 allows loopback via `rule_allowLoopback`): Headless `Google Chrome Beta` with `--proxy-server=http://127.0.0.1:7897` is blocked on Windows.
4. **Live process audit**: Confirm running `Google Chrome Beta` and `Claude` `NetworkService` processes have `ESTABLISHED` TCP sockets **only** to `127.0.0.1:<PROXY_PORT>` (zero direct public IPs, zero fallback to general proxy port `7897`).
