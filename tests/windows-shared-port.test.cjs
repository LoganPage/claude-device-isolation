const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const guide = readFileSync(path.join(__dirname,
  "../skills/claude-device-isolation/references/proxy.md"), "utf8");
const section = guide.split("### Shared-port rule order")[1];
const block = section.match(/\x60{3}javascript\r?\n([\s\S]*?)\r?\n\x60{3}/)[1];

function apply(config) {
  vm.runInNewContext(block, { config }, { timeout: 1000 });
  return config;
}

const expected = [
  "AND,((IN-PORT,7897),(DOMAIN-SUFFIX,ant.dev)),REJECT",
  "AND,((IN-PORT,7897),(DOMAIN-SUFFIX,antspace.dev)),REJECT",
  "AND,((IN-PORT,7897),(DOMAIN,anthropic.auth0.com)),REJECT",
  "AND,((IN-PORT,7897),(DOMAIN,anthropic-com.ghost.io)),REJECT",
  "AND,((IN-PORT,7897),(DOMAIN,anthropic.com.cdn.cloudflare.net)),REJECT",
];

test("the five scoped rejects follow the ten process rejects", () => {
  const rules = Array.from(apply({}).rules);
  assert.equal(rules.length, 15);
  assert.ok(rules.slice(0, 10).every(r => /^PROCESS-(NAME|PATH-REGEX),.+,REJECT$/.test(r)));
  assert.deepEqual(rules.slice(10), expected);
});

test("reloading removes duplicates and preserves unrelated routes in order", () => {
  const other = [
    "DOMAIN-SUFFIX,auth0.com,Other",
    "DOMAIN-SUFFIX,ghost.io,Other",
    "DOMAIN-SUFFIX,cloudflare.net,Other",
    "AND,((IN-PORT,7901),(DOMAIN-SUFFIX,ant.dev)),Other",
    "MATCH,Other",
  ];
  const config = apply({ rules: [...other, "PROCESS-NAME,Claude.exe,Other", ...expected, ...expected] });
  const once = Array.from(config.rules);
  assert.equal(once[0], "PROCESS-NAME,Claude.exe,REJECT");
  assert.deepEqual(once.slice(10), [...expected, ...other]);
  assert.deepEqual(Array.from(apply(config).rules), once);
});

test("the Windows block changes only the shared rule table", () => {
  const config = {
    dns: { "nameserver-policy": { "+.claude.ai": ["test"] } },
    listeners: [{ port: 7899, rule: "dedicated" }],
    "sub-rules": { dedicated: ["MATCH,Approved"] },
    "proxy-groups": [{ name: "Approved", type: "select", proxies: ["REJECT"] }],
  };
  const before = structuredClone(config);
  const { rules, ...unchanged } = apply(config);
  assert.deepEqual(unchanged, before);
  assert.deepEqual(Array.from(rules).slice(10), expected);
});
