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

  // Optional guard: block Claude domains on the default daily proxy port (e.g., 7897)
  // so regular browsers never accidentally visit Claude on a wrong node.
  // Dedicated listener 127.0.0.1:17990 bypasses `rules` and is NOT affected by this.
  const GUARDED_DOMAINS = [
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claude.app",
    "claudeusercontent.com",
    "claudemcpcontent.com",
  ];
  const rejectRules = GUARDED_DOMAINS.map((d) => `DOMAIN-SUFFIX,${d},REJECT`);
  config.rules = rejectRules.concat(
    config.rules.filter((r) => !rejectRules.includes(r))
  );

  return config;
}
```

### Reload & Verify

1. Reload profile in Clash Verge (or quit and relaunch Clash Verge).
2. In Clash Verge **Proxies**, confirm `Claude-Dedicated` appears at the top and select your primary approved node.
3. Run live checks:
   - **macOS / Linux shell**:
     ```bash
     # 1. Confirm 17990 is listening
     nc -z -w 1 127.0.0.1 17990 && echo "17990 LISTENING"
     # 2. Confirm 17990 exits via expected target region (e.g. SG)
     curl -sS --max-time 10 -x http://127.0.0.1:17990 https://ipinfo.io/country
     # 3. Confirm default port 7897 rejects claude.ai (optional guard check)
     curl -sSI --max-time 6 -x http://127.0.0.1:7897 https://claude.ai
     ```
   - **Windows PowerShell**:
     ```powershell
     Test-NetConnection -ComputerName 127.0.0.1 -Port 17990
     curl.exe -sS --max-time 10 -x http://127.0.0.1:17990 https://ipinfo.io/country
     curl.exe -sSI --max-time 6 -x http://127.0.0.1:7897 https://claude.ai
     ```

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
