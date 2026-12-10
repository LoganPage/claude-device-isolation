# Proxy Software Configuration Guide (Clash Verge Rev / Mihomo / Sing-box)

This guide configures a **dedicated local HTTP proxy port (`127.0.0.1:17990`)** bound directly to a **dedicated Selector proxy group** containing only approved target-region nodes plus `REJECT`.

## Why Listener-Level Binding Beats Domain Rules Alone

- **Zero missed domains**: Mihomo's `listeners[].proxy` bypasses the global `rules:` table, so **100% of traffic** sent to `127.0.0.1:17990` (including `claude.ai`, `anthropic.com`, OAuth, CDNs, MCP endpoints, and any future Anthropic domains) exits through your chosen node.
- **Zero interference with daily browsing**: Switching your regular proxy group (e.g., on port `7897`) to another country never affects Claude apps locked to `17990`.
- **Instant GUI failover & kill-switch**: Because `17990` binds to a `select` group (rather than a single hardcoded node), you can switch to a backup approved node or click `REJECT` directly in the Clash Verge UI without touching launchers or firewall rules.
- **Accidental leak guard on default port (`7897`)**: Optional `DOMAIN-SUFFIX -> REJECT` rules in `Script.js` block Claude domains on the regular proxy port so everyday browsers cannot accidentally open Claude on the wrong IP.

---

## 1. Clash Verge Rev (macOS & Windows)

### Config File Paths

- **macOS**:
  - Global Merge: `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles/Merge.yaml`
  - Global Script: `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles/Script.js`
- **Windows**:
  - Global Merge: `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Merge.yaml`
  - Global Script: `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Script.js`

> **Important**: Always back up existing `Merge.yaml` and `Script.js` first, and **preserve** any existing custom rules (e.g., iCloud/Apple direct rules) when editing `Script.js`.

### Global Merge (`Merge.yaml`)

```yaml
---
profile:
  store-selected: true
listeners:
  - name: Claude-Dedicated
    type: http
    listen: 127.0.0.1
    port: 17990
    proxy: "Claude-Dedicated"
```

*(Ensure the `proxy:` string matches the exact `group` name created in `Script.js` below, and enable `store-selected: true` so your chosen node persists across restarts.)*

### Global Script (`Script.js`)

Replace `APPROVED_NODES` with the **exact node names** from your Clash Verge subscription (e.g., your static residential ISP node first, followed by approved backup nodes in the same region):

```javascript
// Define main function (script entry)
function main(config, profileName) {
  const GROUP_NAME = "Claude-Dedicated";

  // Replace with exact node names from your subscription (same target region only)
  const APPROVED_NODES = [
    "SG-Static-ISP-Primary",
    "SG-Backup-1",
    "SG-Backup-2",
  ];

  config.proxies = config.proxies || [];
  config["proxy-groups"] = config["proxy-groups"] || [];
  config.rules = config.rules || [];

  // Keep only nodes that actually exist in the current subscription (avoids load failure on rename)
  const available = new Set(config.proxies.map((p) => p.name));
  const validNodes = APPROVED_NODES.filter((n) => available.has(n));

  // Always REPLACE any pre-existing group with GROUP_NAME so an upstream subscription
  // cannot smuggle DIRECT or unapproved nodes under the same name.
  // Fails closed to ["REJECT"] if none of APPROVED_NODES exist.
  config["proxy-groups"] = config["proxy-groups"].filter(
    (g) => g.name !== GROUP_NAME
  );
  config["proxy-groups"].unshift({
    name: GROUP_NAME,
    type: "select",
    proxies: validNodes.length > 0 ? validNodes.concat(["REJECT"]) : ["REJECT"],
  });

  // Recommended guard: block ALL 17 Claude/Anthropic domains + Anthropic IP CIDRs
  // on the default daily proxy port (e.g., 7897) and rewrite any upstream subscription
  // rules matching Claude/Anthropic domains or CIDRs to REJECT so secondary domains
  // (claude.dev, anthropic.team, etc.) or IP rules never leak into another proxy group.
  // Dedicated listener 127.0.0.1:17990 bypasses `rules` and is NOT affected by this.
  const GUARDED_DOMAINS = [
    "anthropic.com",
    "anthropic.team",
    "claude.ai",
    "claude.com",
    "claude.app",
    "claude.dev",
    "claude.new",
    "claude.site",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "claudemcpclient.com",
    "claudeacademy.com",
    "claudepages.dev",
    "claudestudio.com",
    "chatbotclaude.com",
    "clau.de",
    "servd-anthropic-website.b-cdn.net",
  ];
  const ANTHROPIC_CIDRS = ["160.79.104.0/23", "2607:6bc0::/48"];
  const rejectRules = GUARDED_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},REJECT`).concat([
    "IP-CIDR,160.79.104.0/23,REJECT,no-resolve",
    "IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve",
  ]);
  const domainTypes = new Set([
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
  ]);
  const ipTypes = new Set(["IP-CIDR", "IP-CIDR6"]);
  const isClaudeRule = (rule) => {
    const parts = String(rule).split(",");
    if (parts.length < 3) return false;
    const type = parts[0].trim().toUpperCase();
    if (domainTypes.has(type)) return /anthropic|claude|clau\.de/i.test(parts[1]);
    if (ipTypes.has(type)) return ANTHROPIC_CIDRS.includes(parts[1].trim());
    return false;
  };
  const rest = config.rules
    .filter((r) => !rejectRules.includes(r))
    .map((r) => {
      if (!isClaudeRule(r)) return r;
      const parts = String(r).split(",");
      parts[2] = "REJECT";
      return parts.join(",");
    });
  config.rules = rejectRules.concat(rest);

  return config;
}
```

### Reload & Verify

1. Reload profile in Clash Verge (re-activate profile; avoid clicking "Update Subscription" during verification so upstream changes don't confound tests).
2. In Clash Verge **Proxies**, confirm `Claude-Dedicated` appears at the top and select your primary approved node.
3. Run **safe** live & static checks (**never** send a live HTTP request to `claude.ai` over `7897`—verify `7897` blocking statically via the local `/rules` API so a misconfiguration cannot leak):
   - **macOS / Linux shell**:
     ```bash
     # 1. Confirm 17990 is listening
     nc -z -w 1 127.0.0.1 17990 && echo "17990 LISTENING"
     # 2. Confirm 17990 exits via expected target region (neutral target)
     curl -sS --max-time 10 -x http://127.0.0.1:17990 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc)='
     # 3. Statically verify final composed rules via Mihomo unix socket (never rely on config files alone)
     SOCK="/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock"
     curl -sS --unix-socket "$SOCK" http://localhost/rules | python3 -c 'import json,sys; print([r for r in json.load(sys.stdin)["rules"] if "claude" in r.get("payload","").lower() or "anthropic" in r.get("payload","").lower()][:25])'
     ```
   - **Windows PowerShell**:
     ```powershell
     Test-NetConnection -ComputerName 127.0.0.1 -Port 17990
     (curl.exe -sS --max-time 10 -x http://127.0.0.1:17990 https://www.cloudflare.com/cdn-cgi/trace) -match '^(ip|loc)='
     ```
   - *(Also confirm `enable_proxy_guard: true` in `verge.yaml` and that `system_proxy_bypass` contains no Claude/Anthropic domains.)*
   - *(New account exit IP quality pre-check)* Inspect the exit node's ASN and ISP (`curl -sS --max-time 10 -x http://127.0.0.1:17990 https://ipinfo.io/json`) and check its residential/ISP classification and Fraud Score (e.g., Scamalytics / Ping0) before binding or logging into a new account; avoid shared datacenter/hosting VPN IPs.

---

## Coexisting with TUN Mode (macOS & Windows)

By network-stack layering (application target → OS firewall / WFP / Network Extension → kernel routing table / TUN), apps explicitly configured with `--proxy-server="http://127.0.0.1:17990"` talk to loopback (`127.0.0.1`), which **bypasses TUN** and hits Mihomo's `Claude-Dedicated` listener (`proxy: "Claude-Dedicated"`), bypassing the global `rules:` table too.

However, **especially on Windows** where Clash Verge enables full-route TUN (`auto-route: true`, `strict-route: true`, `dns-hijack`) by default, add these safeguards to `Merge.yaml` (or profile Merge) so TUN never interferes with `17990` or leaks DNS:

```yaml
tun:
  # Prevent TUN from capturing loopback listeners (127.0.0.1:17990)
  route-exclude-address:
    - 127.0.0.0/8
    - ::1/128

dns:
  ipv6: false
  fake-ip-filter:
    - "localhost"
    - "127.*.*.*"
    - "::1"
  # Critical on both Windows (TUN dns-hijack) and macOS (/etc/resolver -> Clash DNS):
  # Pin ALL 17 Claude/Anthropic domains in nameserver-policy to your dedicated Claude group.
  # Quote DoH URLs (containing ":" and "#") and prefer Cloudflare 1.1.1.1 DoH alone
  # (Google 8.8.8.8 Anycast in Singapore can load-balance recursive lookups to Hong Kong clusters).
  nameserver-policy:
    "+.claude.ai": &claude_dns
      - "https://1.1.1.1/dns-query#Claude-Dedicated"
    "+.claude.com": *claude_dns
    "+.anthropic.com": *claude_dns
    "+.anthropic.team": *claude_dns
    "+.claude.app": *claude_dns
    "+.claude.dev": *claude_dns
    "+.claude.new": *claude_dns
    "+.claude.site": *claude_dns
    "+.claudeusercontent.com": *claude_dns
    "+.claudemcpcontent.com": *claude_dns
    "+.claudemcpclient.com": *claude_dns
    "+.claudeacademy.com": *claude_dns
    "+.claudepages.dev": *claude_dns
    "+.claudestudio.com": *claude_dns
    "+.chatbotclaude.com": *claude_dns
    "+.clau.de": *claude_dns
    "+.servd-anthropic-website.b-cdn.net": *claude_dns
```

*(Replace `Claude-Dedicated` with your actual Claude selector group name. If you do not need TUN for non-proxy CLI/desktop apps, turning TUN off keeps system DNS and routing simpler on both macOS and Windows.)*

### External Links & OAuth Opened from Claude Desktop
Clicking links (e.g., GitHub repos or GitHub OAuth) inside Claude Desktop invokes the OS default browser (usually regular Chrome/Edge on `7897`), **not** the isolated browser. Because `7897` rejects `claude.ai` callbacks, complete OAuth / sensitive links by copying the URL into the dedicated browser (or logging into `claude.ai` in the dedicated browser to connect GitHub), or use a browser router (e.g., **Finicky** on macOS matching `options.opener.bundleId === "com.anthropic.claudefordesktop"`) to route links opened by Claude Desktop to the dedicated browser launcher.

---

## 2. Other Proxy Cores (Quick Equivalent Templates)

### Plain Mihomo / Clash Meta (`config.yaml`)
Uses the exact same top-level `listeners:` and `proxy-groups:` blocks shown above — no separate `Merge.yaml`/`Script.js` needed.

### Sing-box (`config.json`)
Add a dedicated HTTP inbound on `127.0.0.1:17990` and route that inbound tag directly to your dedicated selector outbound:

```json
{
  "inbounds": [
    {
      "type": "http",
      "tag": "claude-in",
      "listen": "127.0.0.1",
      "listen_port": 17990
    }
  ],
  "outbounds": [
    {
      "type": "selector",
      "tag": "claude-select",
      "outbounds": ["SG-Static-ISP-Primary", "SG-Backup-1", "block"]
    },
    { "type": "block", "tag": "block" }
  ],
  "route": {
    "rules": [
      { "inbound": ["claude-in"], "outbound": "claude-select" }
    ]
  }
}
```
