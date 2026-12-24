# Proxy Software Configuration Guide (Clash Verge Rev / Mihomo / Sing-box)

This guide configures a **dedicated local HTTP proxy port (`127.0.0.1:17990`)** bound directly to a **dedicated Selector proxy group** containing only approved target-region nodes plus `REJECT`.

## Why Listener-Level Binding Beats Domain Rules Alone

- **Dedicated routing.** In this template `listeners[].proxy` directs requests reaching the listener to its approved group. A successful probe on that listener says nothing about a child process that uses another route.
- **Separate selectors.** Keep the dedicated group independent of the daily proxy group. Verify both selections after each reload.
- **Instant GUI failover & kill-switch**: Because `17990` binds to a `select` group (rather than a single hardcoded node), you can switch to a backup approved node or click `REJECT` directly in the Clash Verge UI without touching launchers or firewall rules.
- **Shared-port protection.** The Windows process rules below apply to the shared rule table. Dedicated clients must use their own listener. Preserve any existing listener-specific sub-rules and test their final routing independently.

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

For an existing deployment, save the active profile’s rule enhancement, merge and script files as well. Record the dedicated listener, its sub-rules, the selected group members and the order of unrelated rules locally. Apply only the guard changes you need. The following listener and group examples are for a new installation.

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

  // Protect the 17 listed domain suffixes and three published inbound networks.
  // on the default daily proxy port (e.g., 7897) and rewrite any upstream subscription
  // rules matching Claude/Anthropic domains or CIDRs to REJECT so secondary domains
  // (claude.dev, anthropic.team, etc.) use the same shared-port guard.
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
  const ANTHROPIC_CIDRS = ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"];
  const rejectRules = GUARDED_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},REJECT`).concat([
    "IP-CIDR,160.79.104.0/23,REJECT,no-resolve",
    "IP-CIDR,153.61.224.0/22,REJECT,no-resolve",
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
    if (ipTypes.has(type)) return ANTHROPIC_CIDRS.includes(parts[1].trim().toLowerCase());
    return false;
  };
  const rest = config.rules
    .map((r) => {
      if (!isClaudeRule(r)) return r;
      const parts = String(r).split(",");
      if (ipTypes.has(parts[0].trim().toUpperCase())) {
        return [parts[0].trim().toUpperCase(), parts[1].trim(), "REJECT", "no-resolve"].join(",");
      }
      parts[2] = "REJECT";
      return parts.join(",");
    })
    .filter((r) => !rejectRules.includes(r));
  config.rules = rejectRules.concat(rest);

  return config;
}
```

### Shared-port rule order

Use the **inbound** list in [Anthropic’s IP address documentation](https://platform.claude.com/docs/en/api/ip-addresses). Your computer initiates outbound connections to those destinations. The outbound list on that page describes connections that Anthropic initiates. Recheck the published ranges before deploying. `no-resolve` lets an IP rule inspect an address already available to Mihomo without forcing a DNS lookup. Keep the domain rules too.

On Windows, put the following block **inside the last active profile script’s `main` function**, after any code that prepends other rules and immediately before `return config`. If the global script is the last writer, put it there. The block assumes the listed process rules have no extra match conditions. Review collisions and adapt names to the verified installation. The block only changes the shared `config.rules` array.

Set `claudeSharedPort` to the daily proxy's inbound port (default `7897`). The five additional [Mihomo rules](https://wiki.metacubex.one/en/config/rules/) match only that port. `DOMAIN-SUFFIX` covers each root and its subdomains. `DOMAIN` matches one host, leaving other Auth0, Ghost and Cloudflare tenants alone. These rules require a visible hostname. They cannot intercept direct connections or DNS lookups. Keep the 17-domain DNS policy, Windows NRPT and dedicated listener unchanged.

```javascript
const claudeProcessRejects = [
  "PROCESS-NAME,Claude.exe,REJECT",
  "PROCESS-NAME,claude-desktop.exe,REJECT",
  "PROCESS-NAME,cowork-svc.exe,REJECT",
  "PROCESS-NAME,chrome-native-host.exe,REJECT",
  "PROCESS-NAME,claude-ssh-broker.exe,REJECT",
  "PROCESS-NAME,claude-ssh-proxy.exe,REJECT",
  "PROCESS-NAME,claude.exe,REJECT",
  "PROCESS-PATH-REGEX,(?i)\\\\AnthropicClaude\\\\,REJECT",
  "PROCESS-PATH-REGEX,(?i)\\\\Claude\\\\claude-code\\\\,REJECT",
  "PROCESS-PATH-REGEX,(?i)\\\\anthropic\\.claude-code-,REJECT",
];
const claudeProcessKeys = new Set(
  claudeProcessRejects.map(r => r.slice(0, r.lastIndexOf(",")))
);
const claudeSharedPort = 7897;
const claudePortRejects = [
  `AND,((IN-PORT,${claudeSharedPort}),(DOMAIN-SUFFIX,ant.dev)),REJECT`,
  `AND,((IN-PORT,${claudeSharedPort}),(DOMAIN-SUFFIX,antspace.dev)),REJECT`,
  `AND,((IN-PORT,${claudeSharedPort}),(DOMAIN,anthropic.auth0.com)),REJECT`,
  `AND,((IN-PORT,${claudeSharedPort}),(DOMAIN,anthropic-com.ghost.io)),REJECT`,
  `AND,((IN-PORT,${claudeSharedPort}),(DOMAIN,anthropic.com.cdn.cloudflare.net)),REJECT`,
];
const claudeRemainingRules = (config.rules || []).filter(rule => {
  const [type, payload] = String(rule).split(",");
  return !claudeProcessKeys.has(type + "," + payload) && !claudePortRejects.includes(rule);
});
config.rules = claudeProcessRejects.concat(claudePortRejects, claudeRemainingRules);
```

A script that finds process rules by their old group name will miss them after the target changes to `REJECT`. Match the exact process type and payload instead. Preserve unrelated rules in their original order. If the ten process rejects are already in place, insert only the five port-specific rules immediately after them. Remove duplicate copies of those five rules before reinserting them.

### Reload & Verify

1. Reload profile in Clash Verge (re-activate profile; avoid clicking "Update Subscription" during verification so upstream changes don't confound tests).
2. For a new installation select an approved exit. For an existing installation compare each selector with its pre-change value, including unrelated groups. Check the active mode and inspect the live rules after **all** enhancements have run. On Windows, confirm positions 1–10 contain the ten process rejects and 11–15 contain the five `AND` rejects above, each enabled once with the correct inbound port and match type. For all platforms confirm the first applicable rule rejects each protected domain and network. Check the generated rules for `no-resolve` on every protected CIDR. Confirm the dedicated listener, its sub-rules and unrelated routing remain unchanged.
3. Run **safe** live & static checks (**never** send a live HTTP request to `claude.ai` over `7897`—verify `7897` blocking statically via the local `/rules` API so a misconfiguration cannot leak):
   - **macOS / Linux shell**:
     ```bash
     # 1. Confirm 17990 is listening
     nc -z -w 1 127.0.0.1 17990 && echo "17990 LISTENING"
     # 2. Confirm 17990 exits via expected target region (neutral target)
      curl -q -fsS --max-time 10 --proxy http://127.0.0.1:17990 --noproxy "" https://www.cloudflare.com/cdn-cgi/trace | grep '^loc='
     # 3. Statically verify final composed rules via Mihomo unix socket (never rely on config files alone)
     SOCK="/var/run/clash-verge-service/users/$(id -u)/verge-mihomo.sock"
      curl -q -fsS --unix-socket "$SOCK" http://localhost/rules | python3 -c 'import json,sys; rules=json.load(sys.stdin)["rules"]; nets={"160.79.104.0/23","153.61.224.0/22","2607:6bc0::/48"}; print([(i+1,r["payload"],r.get("proxy")=="REJECT") for i,r in enumerate(rules) if r.get("payload") in nets])'
     ```
   - **Windows PowerShell**:
     ```powershell
     Test-NetConnection -ComputerName 127.0.0.1 -Port 17990
      # PowerShell 7.3+ with standard native argument passing
      (curl.exe -q -fsS --max-time 10 --proxy http://127.0.0.1:17990 --noproxy "" https://www.cloudflare.com/cdn-cgi/trace) -match '^loc='
      # Discover the active local controller without displaying configuration or credentials.
      [IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'verge-mihomo' }
     ```
   - Query the active controller locally with a trusted client. In Windows service mode the production pipe may differ from a stale sidecar entry. Compare `/rules` and `/proxies` locally. Do not publish raw responses, node names, endpoints or authentication data. Mark any inaccessible check unverified. Also confirm the system proxy guard and bypass list.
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
