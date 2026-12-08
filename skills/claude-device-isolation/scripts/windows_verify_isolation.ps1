<#
.SYNOPSIS
  READ-ONLY verifier for the local Claude isolation setup (Clash dedicated listener, firewall, WFP,
  managed-settings, launchers, DNS). It changes nothing on the system.
  Side effects: creates/deletes temp folders for headless Chrome Beta probes; with -SaveBaseline
  writes verify-baseline.json next to this script.

.EXAMPLE
  # once, on a known-good state:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG -SaveBaseline
  # before AND after every change (by you or by an AI agent); a new FAIL means roll back:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\windows_verify_isolation.ps1 -ProxyPort 17990 -ExpectCountry SG

.NOTES
  Assumes Clash Verge Rev (mihomo) with a dedicated listener on 127.0.0.1:<ProxyPort> bound to a
  select group whose name contains "Claude", firewall/WFP deployed by windows_apply_firewall.ps1.
  Exit code 0 = no FAIL, 1 = at least one FAIL.
  Status meanings:
    FAIL        invariant broken -> Claude may leak / connect directly. Stop and roll back.
    WARN        known audit item not fixed yet (or degraded hardening). Not a leak by itself.
    UNVERIFIED  could not be tested (missing control, not admin, ...). Never treat as PASS.
  Live probes (skip with -SkipLive): one direct curl to www.cloudflare.com/cdn-cgi/trace as the
  unblocked control (no Claude data, IP is never printed), plus headless Chrome Beta probes.
  Run in Windows PowerShell 5.1 as Administrator for the WFP section.
#>
[CmdletBinding()]
param(
    [int]$ProxyPort = 17990,
    [int]$AltPort = 7897,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]{2}$')][string]$ExpectCountry,
    [switch]$SkipLive,
    [switch]$SaveBaseline,
    [string]$UserProfilePath = $env:USERPROFILE,
    [string]$BaselineFile = (Join-Path $PSScriptRoot 'verify-baseline.json')
)
$ExpectCountry = $ExpectCountry.ToUpper()

$ErrorActionPreference = 'Continue'
$Results = [System.Collections.Generic.List[object]]::new()
function Add-Result([string]$Id, [string]$Status, [string]$Detail) {
    $Results.Add([pscustomobject]@{ Id = $Id; Status = $Status; Detail = $Detail })
}

$LocalAppData   = Join-Path $UserProfilePath 'AppData\Local'
$RoamingAppData = Join-Path $UserProfilePath 'AppData\Roaming'
$ClashDir       = Join-Path $RoamingAppData 'io.github.clash-verge-rev.clash-verge-rev'
$ClashRuntime   = Join-Path $ClashDir 'clash-verge.yaml'
$ChromeBetaExe  = 'C:\Program Files\Google\Chrome Beta\Application\chrome.exe'
$ManagedFile    = 'C:\Program Files\ClaudeCode\managed-settings.json'
$TraceUrl       = 'https://www.cloudflare.com/cdn-cgi/trace'
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$RequiredGuard    = @('claude.ai', 'claude.com', 'anthropic.com', 'claude.app', 'claudeusercontent.com', 'claudemcpcontent.com', 'clau.de')
$RecommendedGuard = @('claude.site', 'claude.dev', 'claude.new', 'claudepages.dev', 'anthropic.team', 'claudeacademy.com', 'claudemcpclient.com', 'claudestudio.com', 'chatbotclaude.com')

# =====================================================================
# C. Clash runtime config (generated clash-verge.yaml) - parsed by Python/PyYAML
# =====================================================================
$PyCode = @'
import sys, json, hashlib, re
try:
    import yaml
except Exception as e:
    print(json.dumps({"error": "pyyaml missing: %s" % e})); sys.exit(0)
path, port = sys.argv[1], int(sys.argv[2])
req = [d for d in sys.argv[3].split(',') if d]
rec = [d for d in sys.argv[4].split(',') if d]
c = yaml.safe_load(open(path, encoding='utf-8'))
out = {}
L = c.get('listeners') or []
mine = [l for l in L if str(l.get('port')) == str(port)]
out['listener_count'] = len(mine)
grp = None
if mine:
    l = mine[0]
    grp = l.get('proxy')
    out['listener'] = {'listen': l.get('listen'), 'type': l.get('type'),
                       'group_has_claude': 'claude' in str(grp).lower(),
                       'has_rule_override': bool(l.get('rule'))}
out['port_conflicts'] = [k for k in ('port', 'mixed-port', 'socks-port', 'redir-port', 'tproxy-port') if str(c.get(k)) == str(port)]
out['allow_lan'] = c.get('allow-lan')
proxies = {p.get('name'): p for p in (c.get('proxies') or [])}
groups = {g.get('name'): g for g in (c.get('proxy-groups') or [])}
builtin_bad = ('DIRECT', 'COMPATIBLE', 'PASS')
if grp in groups:
    g = groups[grp]
    mem = g.get('proxies') or []
    out['group'] = {
        'type': g.get('type'), 'n': len(mem), 'has_reject': 'REJECT' in mem,
        'bad_builtin': [m for m in mem if m in builtin_bad],
        'nested': sum(1 for m in mem if m in groups),
        'unknown': sum(1 for m in mem if m not in proxies and m not in groups and m not in builtin_bad and m not in ('REJECT', 'REJECT-DROP')),
        'non_tls': sum(1 for m in mem if m in proxies and proxies[m].get('type') in ('http', 'socks5') and not proxies[m].get('tls')),
        'dynamic': bool(g.get('use') or g.get('filter') or g.get('include-all') or g.get('include-all-proxies') or g.get('include-all-providers')),
        'fingerprint': hashlib.sha256(json.dumps([grp, mem, [(x.get('listen'), x.get('type'), x.get('port'), x.get('proxy')) for x in mine]], ensure_ascii=True).encode('ascii')).hexdigest()[:16],
    }
else:
    out['group'] = None
rules = [str(r) for r in (c.get('rules') or [])]
def first_target(domain):
    for r in rules:
        p = [x.strip() for x in r.split(',')]
        if p[0] == 'MATCH':
            return 'MATCH'
        if len(p) < 3:
            continue
        t, v, tgt = p[0], p[1].lower(), p[2]
        if t == 'DOMAIN-SUFFIX' and (domain == v or domain.endswith('.' + v)):
            return tgt
        if t == 'DOMAIN' and domain == v:
            return tgt
        if t == 'DOMAIN-KEYWORD' and v in domain:
            return tgt
    return None
out['guard_req_bad'] = [d for d in req if first_target(d) != 'REJECT']
out['guard_rec_bad'] = [d for d in rec if first_target(d) != 'REJECT']
bad_proc, idx, path_rules, lower_name = [], [], 0, 0
for i, r in enumerate(rules):
    p = [x.strip() for x in r.split(',')]
    if len(p) < 3 or not p[0].startswith('PROCESS'):
        continue
    named = bool(re.search(r'claude|anthropic', p[1], re.I))
    if named or p[2] == grp:
        idx.append(i)
    if named:
        if p[2] != grp and p[2] != 'REJECT':
            bad_proc.append(p[0] + ',' + p[1])
        if p[0] == 'PROCESS-PATH-REGEX' and re.search(r'anthropicclaude', p[1], re.I):
            path_rules += 1
        if p[0] == 'PROCESS-NAME' and p[1] == 'claude.exe':
            lower_name += 1
out['bad_process_rules'] = bad_proc
out['path_rules'] = path_rules
out['lower_name_rule'] = lower_name
out['proc_rule_count'] = len(idx)
out['proc_rules_on_top'] = (len(idx) > 0 and max(idx) == len(idx) - 1)
direct_claude = []
for r in rules:
    p = [x.strip() for x in r.split(',')]
    if len(p) >= 3 and p[0] in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD') and re.search(r'claude|anthropic|clau\.de', p[1], re.I) and p[2] == 'DIRECT':
        direct_claude.append(p[0] + ',' + p[1])
out['direct_claude'] = direct_claude
d = c.get('dns') or {}
out['dns'] = {'enable': d.get('enable'), 'listen': d.get('listen'), 'mode': d.get('enhanced-mode')}
print(json.dumps(out, ensure_ascii=True))
'@

$clash = $null
$py = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not (Test-Path -LiteralPath $ClashRuntime)) {
    Add-Result 'C00' 'FAIL' "Clash runtime config not found: $ClashRuntime"
} elseif (-not $py) {
    Add-Result 'C00' 'UNVERIFIED' 'python not found; Clash config checks skipped'
} else {
    $pyFile = Join-Path $env:TEMP ('ci_verify_' + [guid]::NewGuid().ToString('N') + '.py')
    Set-Content -LiteralPath $pyFile -Value $PyCode -Encoding ASCII
    try {
        $raw = (& $py -I $pyFile $ClashRuntime $ProxyPort ($RequiredGuard -join ',') ($RecommendedGuard -join ',') 2>$null | Out-String)
    } finally { Remove-Item -LiteralPath $pyFile -Force -ErrorAction SilentlyContinue }
    try { $clash = $raw | ConvertFrom-Json } catch { $clash = $null }
    if (-not $clash -or $clash.error) {
        Add-Result 'C00' 'UNVERIFIED' ("Clash config parse failed: " + $(if ($clash) { $clash.error } else { $raw.Trim() }))
        $clash = $null
    }
}

if ($clash) {
    $l = $clash.listener
    if ($clash.listener_count -eq 1 -and $l.listen -eq '127.0.0.1' -and $l.group_has_claude -and -not $l.has_rule_override) {
        Add-Result 'C01' 'PASS' "Dedicated listener 127.0.0.1:$ProxyPort ($($l.type)) bound to the Claude group"
    } else {
        Add-Result 'C01' 'FAIL' "Dedicated listener on $ProxyPort wrong/missing (count=$($clash.listener_count), listen=$($l.listen), claudeGroup=$($l.group_has_claude), ruleOverride=$($l.has_rule_override))"
    }
    if (@($clash.port_conflicts).Count -eq 0) { Add-Result 'C02' 'PASS' "No other inbound uses port $ProxyPort" }
    else { Add-Result 'C02' 'FAIL' ("Port $ProxyPort also used by: " + (@($clash.port_conflicts) -join ',')) }

    $g = $clash.group
    if (-not $g) {
        Add-Result 'C03' 'FAIL' 'Listener target group not found in proxy-groups'
    } else {
        $problems = @()
        if ($g.type -ne 'select') { $problems += "type=$($g.type)" }
        if (-not $g.has_reject) { $problems += 'no REJECT member' }
        if (@($g.bad_builtin).Count -gt 0) { $problems += ('contains ' + (@($g.bad_builtin) -join ',')) }
        if ($g.nested -gt 0) { $problems += "$($g.nested) nested group(s)" }
        if ($g.unknown -gt 0) { $problems += "$($g.unknown) unknown member(s)" }
        if ($g.dynamic) { $problems += 'uses use/filter/include-all (dynamic members)' }
        if ($problems.Count -eq 0) { Add-Result 'C03' 'PASS' "Claude group: select, $($g.n) members incl. REJECT, no DIRECT/nested/dynamic members" }
        else { Add-Result 'C03' 'FAIL' ('Claude group unsafe: ' + ($problems -join '; ')) }
        if ($g.non_tls -eq 0) { Add-Result 'C04' 'PASS' 'All Claude group HTTP/SOCKS nodes use TLS' }
        else { Add-Result 'C04' 'WARN' "$($g.non_tls) Claude group node(s) without TLS" }

        if ($SaveBaseline) {
            # Baseline is written at the end, only if C01/C03/L02 pass.
        } elseif (Test-Path -LiteralPath $BaselineFile) {
            $bl = Get-Content -Raw -LiteralPath $BaselineFile | ConvertFrom-Json
            if ($bl.fingerprint -eq $g.fingerprint) { Add-Result 'C05' 'PASS' "Listener + Claude group unchanged since baseline ($($bl.savedAt))" }
            else { Add-Result 'C05' 'FAIL' "Listener or Claude group members CHANGED since baseline ($($bl.savedAt)). Review before continuing." }
        } else {
            Add-Result 'C05' 'WARN' 'No baseline yet; run once with -SaveBaseline on a known-good state'
        }
    }
    if ($clash.allow_lan -eq $false) { Add-Result 'C06' 'PASS' 'allow-lan is false' }
    else { Add-Result 'C06' 'FAIL' "allow-lan = $($clash.allow_lan)" }

    if (@($clash.guard_req_bad).Count -eq 0) { Add-Result 'C07' 'PASS' 'Core Claude domains are REJECTed on the shared rule ports' }
    else { Add-Result 'C07' 'FAIL' ('Core Claude domains NOT rejected on shared ports: ' + (@($clash.guard_req_bad) -join ',')) }
    if (@($clash.guard_rec_bad).Count -eq 0) { Add-Result 'C08' 'PASS' 'Extra Anthropic domains are REJECTed too' }
    else { Add-Result 'C08' 'WARN' ('Not rejected yet: ' + (@($clash.guard_rec_bad) -join ',')) }

    if (@($clash.bad_process_rules).Count -eq 0) { Add-Result 'C09' 'PASS' "All $($clash.proc_rule_count) Claude process rules target the Claude group/REJECT" }
    else { Add-Result 'C09' 'FAIL' ('Claude process rules pointing elsewhere: ' + (@($clash.bad_process_rules) -join ' | ')) }
    if (@($clash.direct_claude).Count -eq 0) { Add-Result 'C10' 'PASS' 'No Claude/Anthropic domain rule goes DIRECT' }
    else { Add-Result 'C10' 'FAIL' ('Claude domains routed DIRECT: ' + (@($clash.direct_claude) -join ' | ')) }

    if ($clash.path_rules -ge 1 -and $clash.lower_name_rule -ge 1) { Add-Result 'C11' 'PASS' 'Path-based (PROCESS-PATH-REGEX) and lowercase claude.exe rules present' }
    else { Add-Result 'C11' 'WARN' "path rules=$($clash.path_rules), lowercase claude.exe rules=$($clash.lower_name_rule)" }
    if ($clash.proc_rules_on_top) { Add-Result 'C12' 'PASS' 'Claude process rules are at the very top of the rule list' }
    else { Add-Result 'C12' 'WARN' 'Claude process rules are not all at the top of the rule list' }
}

# C13: runtime regenerated after enhancement edits
if (Test-Path -LiteralPath $ClashRuntime) {
    $rt = (Get-Item -LiteralPath $ClashRuntime).LastWriteTime
    $newer = @(Get-ChildItem -LiteralPath (Join-Path $ClashDir 'profiles') -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.js', '.yaml' -and $_.LastWriteTime -gt $rt.AddSeconds(2) } | Select-Object -ExpandProperty Name)
    if ($newer.Count -eq 0) { Add-Result 'C13' 'PASS' "Clash runtime config is newer than all profile enhancement files ($rt)" }
    else { Add-Result 'C13' 'WARN' ('Edited after last Clash reload (reload the profile in Clash Verge): ' + ($newer -join ',')) }
}
# C14: system proxy guard
$vergeYaml = Join-Path $ClashDir 'verge.yaml'
if (Test-Path -LiteralPath $vergeYaml) {
    if (Select-String -LiteralPath $vergeYaml -Pattern '^enable_proxy_guard:\s*true\s*$' -Quiet) { Add-Result 'C14' 'PASS' 'Clash Verge system proxy guard is ON' }
    else { Add-Result 'C14' 'WARN' 'Clash Verge system proxy guard is OFF' }
}

# =====================================================================
# L. Live proxy / firewall probes
# =====================================================================
$listen = @(Get-NetTCPConnection -State Listen -LocalPort $ProxyPort -ErrorAction SilentlyContinue)
if ($listen.Count -eq 0) {
    Add-Result 'L01' 'FAIL' "Nothing listens on port $ProxyPort"
} else {
    $bad = @($listen | Where-Object { $_.LocalAddress -ne '127.0.0.1' })
    $owners = @($listen | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Select-Object -Unique)
    if ($bad.Count -eq 0 -and @($owners | Where-Object { $_ -notlike 'verge-mihomo*' }).Count -eq 0) {
        Add-Result 'L01' 'PASS' "Port $ProxyPort listens on 127.0.0.1 only, owned by $($owners -join ',')"
    } else {
        Add-Result 'L01' 'FAIL' ("Port $ProxyPort listeners: " + (($listen | ForEach-Object { "$($_.LocalAddress)" }) -join ',') + " owners=" + ($owners -join ','))
    }
}

function Get-TraceLoc([string]$Text) {
    $m = [regex]::Match([string]$Text, 'loc=([A-Z]{2})')
    if ($m.Success) { return $m.Groups[1].Value } else { return '' }
}
function Invoke-CurlTrace([string]$Proxy) {
    $a = @('-sS', '--max-time', '10')
    if ($Proxy) { $a += @('-x', $Proxy) } else { $a += @('--noproxy', '*') }
    $a += $TraceUrl
    $t = (& curl.exe @a 2>$null | Out-String)
    return (Get-TraceLoc $t)
}
function Invoke-ChromeTrace([string[]]$ExtraArgs) {
    $tmp = Join-Path $env:TEMP ('ci_chrome_' + [guid]::NewGuid().ToString('N'))
    $outFile = "$tmp.out"
    $errFile = "$tmp.err"
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $argList = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        "--user-data-dir=`"$tmp`"", '--dump-dom', '--timeout=8000') + $ExtraArgs + @($TraceUrl)
    try {
        $p = Start-Process -FilePath $ChromeBetaExe -ArgumentList $argList -RedirectStandardOutput $outFile -RedirectStandardError $errFile -PassThru
        if (-not $p.WaitForExit(40000)) { try { $p.Kill() } catch {} }
        Start-Sleep -Milliseconds 800
        $text = if (Test-Path -LiteralPath $outFile) { Get-Content -Raw -LiteralPath $outFile } else { '' }
        return (Get-TraceLoc $text)
    } finally {
        Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
        Remove-Item -Force -LiteralPath $outFile, $errFile -ErrorAction SilentlyContinue
    }
}

$loc = Invoke-CurlTrace "http://127.0.0.1:$ProxyPort"
if ($loc -eq $ExpectCountry) { Add-Result 'L02' 'PASS' "curl via 127.0.0.1:$ProxyPort exits in $loc" }
elseif ($loc) { Add-Result 'L02' 'FAIL' "curl via 127.0.0.1:$ProxyPort exits in $loc (expected $ExpectCountry)" }
else { Add-Result 'L02' 'FAIL' "curl via 127.0.0.1:$ProxyPort got no answer (proxy down or group on REJECT)" }

if ($SkipLive) {
    Add-Result 'L03' 'UNVERIFIED' 'Skipped (-SkipLive)'
    Add-Result 'L04' 'UNVERIFIED' 'Skipped (-SkipLive)'
    Add-Result 'L05' 'UNVERIFIED' 'Skipped (-SkipLive)'
} elseif (-not (Test-Path -LiteralPath $ChromeBetaExe)) {
    Add-Result 'L03' 'UNVERIFIED' 'Chrome Beta not installed'
} else {
    $ctlAlt = Invoke-CurlTrace "http://127.0.0.1:$AltPort"
    $ctlDirect = Invoke-CurlTrace ''

    $b = Invoke-ChromeTrace @("--proxy-server=http://127.0.0.1:$ProxyPort")
    if ($loc -ne $ExpectCountry) { Add-Result 'L03' 'UNVERIFIED' "Chrome Beta via $ProxyPort not judged (control L02 failed)" }
    elseif ($b -eq $ExpectCountry) { Add-Result 'L03' 'PASS' "Firewalled Chrome Beta via $ProxyPort works, exits in $b" }
    else { Add-Result 'L03' 'FAIL' "Firewalled Chrome Beta via $ProxyPort failed (got '$b')" }

    $b = Invoke-ChromeTrace @("--proxy-server=http://127.0.0.1:$AltPort")
    if (-not $ctlAlt) { Add-Result 'L04' 'UNVERIFIED' "Control curl via $AltPort failed; cannot prove blocking" }
    elseif (-not $b) { Add-Result 'L04' 'PASS' "Chrome Beta blocked from wrong loopback port $AltPort (control succeeded)" }
    else { Add-Result 'L04' 'FAIL' "LEAK: Chrome Beta reached the internet via $AltPort (exit $b)" }

    $b = Invoke-ChromeTrace @('--no-proxy-server')
    if (-not $ctlDirect) { Add-Result 'L05' 'UNVERIFIED' 'Control direct curl failed; cannot prove blocking' }
    elseif (-not $b) { Add-Result 'L05' 'PASS' 'Chrome Beta blocked from direct internet (control succeeded)' }
    else { Add-Result 'L05' 'FAIL' 'LEAK: Chrome Beta reached the internet DIRECTLY' }
}

# =====================================================================
# P. Policy files, launchers, script locations
# =====================================================================
$want = "http://127.0.0.1:$ProxyPort"
if (Test-Path -LiteralPath $ManagedFile) {
    try {
        # PS 5.1 ConvertFrom-Json rejects keys differing only by case (HTTP_PROXY/http_proxy): use a case-sensitive parser.
        Add-Type -AssemblyName System.Web.Extensions
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $env0 = $ser.DeserializeObject((Get-Content -Raw -LiteralPath $ManagedFile))['env']
        if (-not $env0) { throw 'no "env" object' }
        function Get-EnvVal($k) { if ($env0.ContainsKey($k)) { [string]$env0[$k] } else { '' } }
        $bad = @()
        foreach ($k in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy') { if ((Get-EnvVal $k) -cne $want) { $bad += "$k=$(Get-EnvVal $k)" } }
        foreach ($k in 'NO_PROXY', 'no_proxy') { $v = Get-EnvVal $k; if (-not ($v -match '127\.0\.0\.1' -and $v -match 'localhost')) { $bad += "$k=$v" } }
        if ((Get-EnvVal 'CLAUDE_CODE_PROXY_RESOLVES_HOSTS') -ne '1') { $bad += 'CLAUDE_CODE_PROXY_RESOLVES_HOSTS' }
        if ($bad.Count -eq 0) { Add-Result 'P01' 'PASS' "managed-settings.json proxy env -> $want" }
        else { Add-Result 'P01' 'FAIL' ('managed-settings.json wrong: ' + ($bad -join '; ')) }
    } catch { Add-Result 'P01' 'FAIL' "managed-settings.json unreadable/invalid JSON: $($_.Exception.Message)" }
} else { Add-Result 'P01' 'FAIL' "managed-settings.json missing: $ManagedFile" }
if (Test-Path 'C:\ProgramData\ClaudeCode\managed-settings.json') { Add-Result 'P02' 'WARN' 'Deprecated C:\ProgramData\ClaudeCode\managed-settings.json exists' }
else { Add-Result 'P02' 'PASS' 'No deprecated ProgramData managed-settings' }

$pfIso = 'C:\Program Files\ClaudeIsolation'
$userIso = Join-Path $LocalAppData 'ClaudeIsolation'
$launchProblems = @(); $foundLaunchers = 0
foreach ($dir in @($pfIso, $userIso)) {
    foreach ($name in 'Launch-ClaudeDesktop.ps1', 'Launch-ClaudeBrowser.ps1') {
        $f = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $foundLaunchers++
        $txt = Get-Content -Raw -LiteralPath $f
        $m = [regex]::Match($txt, '\$ProxyPort\s*=\s*(\d+)')
        if (-not $m.Success -or [int]$m.Groups[1].Value -ne $ProxyPort) { $launchProblems += "$f ProxyPort=$($m.Groups[1].Value)" }
        if ($txt -notmatch '--proxy-server') { $launchProblems += "$f lacks --proxy-server" }
        if ($name -eq 'Launch-ClaudeDesktop.ps1' -and $txt -match "'--host-resolver-rules") { $launchProblems += "$f passes --host-resolver-rules (Desktop refuses to start)" }
        if ($name -eq 'Launch-ClaudeBrowser.ps1' -and $txt -notmatch 'host-resolver-rules') { $launchProblems += "$f lacks --host-resolver-rules" }
    }
}
if ($foundLaunchers -eq 0) { Add-Result 'P03' 'WARN' 'No fail-closed launcher scripts found (Launch-ClaudeDesktop.ps1 / Launch-ClaudeBrowser.ps1)' }
elseif ($launchProblems.Count -eq 0) { Add-Result 'P03' 'PASS' "$foundLaunchers launcher script(s) use port $ProxyPort with required flags" }
else { Add-Result 'P03' 'FAIL' ($launchProblems -join ' | ') }

$applyNames = @('windows_apply_firewall.ps1', 'Apply-ClaudeFirewall.ps1')
$applyPf = @($applyNames | Where-Object { Test-Path -LiteralPath (Join-Path $pfIso $_) }).Count -gt 0
$applyUser = @($applyNames | Where-Object { Test-Path -LiteralPath (Join-Path $userIso $_) }).Count -gt 0
$deskPf = Join-Path $pfIso 'Launch-ClaudeDesktop.ps1'
$deskRefOk = (-not (Test-Path -LiteralPath (Join-Path $userIso 'Launch-ClaudeDesktop.ps1'))) -and
    ((-not (Test-Path -LiteralPath $deskPf)) -or ((Get-Content -Raw -LiteralPath $deskPf) -match [regex]::Escape('Program Files\ClaudeIsolation\')))
if ($applyPf -and -not $applyUser -and $deskRefOk) { Add-Result 'P04' 'PASS' 'Elevated scripts live in admin-only C:\Program Files\ClaudeIsolation' }
else { Add-Result 'P04' 'WARN' "Elevated scripts should live in admin-only C:\Program Files\ClaudeIsolation (ProgramFiles copy=$applyPf, user-writable copy=$applyUser, launcher refs OK=$deskRefOk)" }

$egressOk = @()
foreach ($dir in @($pfIso, $userIso)) {
    foreach ($name in 'Launch-ClaudeDesktop.ps1', 'Launch-ClaudeBrowser.ps1') {
        $f = Join-Path $dir $name
        if (Test-Path -LiteralPath $f) { $egressOk += ((Get-Content -Raw -LiteralPath $f) -match 'cdn-cgi/trace') }
    }
}
if ($egressOk.Count -gt 0 -and -not ($egressOk -contains $false)) { Add-Result 'P07' 'PASS' 'Launchers verify exit country before starting' }
else { Add-Result 'P07' 'WARN' 'Launchers do not verify the exit country' }

$userProxyVars = @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY') | ForEach-Object { $v = [Environment]::GetEnvironmentVariable($_, 'User'); if ($v -and $v -notmatch ":$ProxyPort\b") { "$_=$v" } }
if (@($userProxyVars).Count -eq 0) { Add-Result 'P08' 'PASS' 'No user-level proxy env var pointing to a non-Claude port' }
else { Add-Result 'P08' 'WARN' ('User env: ' + (@($userProxyVars) -join '; ')) }

# =====================================================================
# F. Windows Defender Firewall + WFP
# =====================================================================
$profilesOff = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled -or $_.AllowLocalFirewallRules -eq 'False' })
$thirdParty = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | Where-Object { $_.displayName -notmatch 'Windows' })
if ($profilesOff.Count -eq 0 -and $thirdParty.Count -eq 0) { Add-Result 'F01' 'PASS' 'All firewall profiles enabled, local rules honored, no third-party firewall' }
else { Add-Result 'F01' 'FAIL' ("Profiles off/ignoring local rules: " + (($profilesOff | ForEach-Object Name) -join ',') + " third-party: " + (($thirdParty | ForEach-Object displayName) -join ',')) }

$targets = [System.Collections.Generic.List[string]]::new()
if (Test-Path -LiteralPath $ChromeBetaExe) { $targets.Add($ChromeBetaExe) }
$sq = Join-Path $LocalAppData 'AnthropicClaude'
if (Test-Path -LiteralPath $sq) { Get-ChildItem -LiteralPath $sq -Recurse -Filter '*.exe' -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'squirrel.exe' } | ForEach-Object { $targets.Add($_.FullName) } }
$cliExe = Join-Path $UserProfilePath '.local\bin\claude.exe'
if (Test-Path -LiteralPath $cliExe) { $targets.Add($cliExe) }
$ccDir = Join-Path $RoamingAppData 'Claude\claude-code'
if (Test-Path -LiteralPath $ccDir) { Get-ChildItem -LiteralPath $ccDir -Recurse -Filter '*.exe' -ErrorAction SilentlyContinue | ForEach-Object { $targets.Add($_.FullName) } }
foreach ($ext in '.vscode', '.cursor', '.windsurf') {
    $ed = Join-Path $UserProfilePath "$ext\extensions"
    if (Test-Path -LiteralPath $ed) {
        Get-ChildItem -LiteralPath $ed -Directory -Filter 'anthropic.claude-code-*' -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Join-Path $_.FullName 'resources\native-binary\claude.exe'
            if (Test-Path -LiteralPath $p) { $targets.Add($p) }
        }
    }
}

$lo = $ProxyPort - 1; $hi = $ProxyPort + 1
$rules = @(Get-NetFirewallRule -Group 'ClaudeIsolation' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Outbound' })
$ruleInfo = foreach ($r in $rules) {
    $af = $r | Get-NetFirewallApplicationFilter
    $pf = $r | Get-NetFirewallPortFilter
    $ad = $r | Get-NetFirewallAddressFilter
    [pscustomobject]@{ Program = [string]$af.Program; Proto = [string]$pf.Protocol; RPort = (@($pf.RemotePort) -join ','); RAddr = (@($ad.RemoteAddress) -join ',') }
}
$bound = @{}
$missing = @()
foreach ($t in $targets) {
    $mine = @($ruleInfo | Where-Object { $_.Program -ieq $t })
    $hasPublic = @($mine | Where-Object { $_.RAddr -match '127\.0\.0\.2-255\.255\.255\.255' -and $_.RAddr -match '0\.0\.0\.0-127\.0\.0\.0' -and $_.RAddr -match '::' }).Count -gt 0
    $hasTcp = @($mine | Where-Object { $_.Proto -eq 'TCP' -and $_.RAddr -eq '127.0.0.1' -and $_.RPort -eq "1-$lo,$hi-65535" }).Count -gt 0
    $hasUdp = @($mine | Where-Object { $_.Proto -eq 'UDP' -and $_.RAddr -eq '127.0.0.1' }).Count -gt 0
    if ($hasPublic -and $hasTcp -and $hasUdp) { $bound[$t.ToLowerInvariant()] = $true } else { $missing += $t }
}
if ($targets.Count -eq 0) { Add-Result 'F02' 'FAIL' 'No Claude/Chrome Beta binaries found to check' }
elseif ($missing.Count -eq 0) { Add-Result 'F02' 'PASS' "All $($targets.Count) target binaries have the 3 Defender carve-out block rules for port $ProxyPort" }
else { Add-Result 'F02' 'FAIL' ("Binaries WITHOUT complete Defender rules: " + ($missing -join ' | ')) }

# F06: every running Claude-family process must be firewall-bound
$famNames = '^(claude|claude-desktop|cowork-svc|chrome-native-host|claude-ssh-.*|github-mcp-server)\.exe$'
$running = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ExecutablePath -and (($_.Name -match $famNames) -or ($_.ExecutablePath -ieq $ChromeBetaExe) -or ($_.ExecutablePath -like "$sq\*"))
    } | Select-Object -ExpandProperty ExecutablePath -Unique)
$unboundRunning = @($running | Where-Object { -not $bound.ContainsKey($_.ToLowerInvariant()) })
if ($unboundRunning.Count -eq 0) { Add-Result 'F06' 'PASS' "All $($running.Count) running Claude-family executables are firewall-bound" }
else { Add-Result 'F06' 'FAIL' ('RUNNING but not firewall-bound: ' + ($unboundRunning -join ' | ')) }

# WFP (needs admin)
if (-not $IsAdmin) {
    Add-Result 'F03' 'UNVERIFIED' 'Not running as Administrator; WFP filters not inspected'
} else {
    Add-Type -TypeDefinition @"
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public class CiWfpFilter { public string Name; public string App; public int Port = -1; public string Layer; }
public static class CiWfpAudit {
  [StructLayout(LayoutKind.Sequential)] struct TMPL { public IntPtr providerKey; public Guid layerKey; public int enumType; public uint flags; public IntPtr providerContextTemplate; public uint numFilterConditions; public IntPtr filterCondition; public uint actionMask; public IntPtr calloutKey; }
  [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmEngineOpen0(string s, uint a, IntPtr i, IntPtr sess, out IntPtr h);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr h);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterCreateEnumHandle0(IntPtr h, IntPtr t, out IntPtr e);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterEnum0(IntPtr h, IntPtr e, uint n, out IntPtr entries, out uint c);
  [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr h, IntPtr e);
  [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
  [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string f, out IntPtr blob);
  static readonly Guid PROV = new Guid("7b9a4c11-2e5d-4a91-b8f0-179900007899");
  static readonly Guid V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
  static readonly Guid V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
  static readonly Guid APPID = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
  static readonly Guid RPORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
  static string BlobStr(IntPtr blob) {
    int size = Marshal.ReadInt32(blob); IntPtr data = Marshal.ReadIntPtr(blob, 8);
    if (data == IntPtr.Zero || size <= 0) return "";
    return Marshal.PtrToStringUni(data, size / 2).TrimEnd('\0').ToLowerInvariant();
  }
  public static string AppIdOf(string path) {
    IntPtr b; if (FwpmGetAppIdFromFileName0(path, out b) != 0) return null;
    try { return BlobStr(b); } finally { FwpmFreeMemory0(ref b); }
  }
  public static List<CiWfpFilter> List(out string error) {
    error = null; var res = new List<CiWfpFilter>();
    IntPtr h; uint hr = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out h);
    if (hr != 0) { error = "FwpmEngineOpen0 0x" + hr.ToString("X"); return res; }
    IntPtr prov = Marshal.AllocHGlobal(16); Marshal.StructureToPtr(PROV, prov, false);
    try {
      foreach (var layer in new[] { V4, V6 }) {
        var tm = new TMPL { providerKey = prov, layerKey = layer, enumType = 0, actionMask = 0xFFFFFFFF };
        IntPtr t = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TMPL)));
        try {
          Marshal.StructureToPtr(tm, t, false);
          IntPtr e; hr = FwpmFilterCreateEnumHandle0(h, t, out e);
          if (hr != 0) { error = "FwpmFilterCreateEnumHandle0 0x" + hr.ToString("X"); return res; }
          try {
            while (true) {
              IntPtr en; uint c; hr = FwpmFilterEnum0(h, e, 512, out en, out c);
              if (hr != 0) { error = "FwpmFilterEnum0 0x" + hr.ToString("X"); return res; }
              if (c == 0) break;
              try {
                for (int i = 0; i < c; i++) {
                  IntPtr f = Marshal.ReadIntPtr(en, i * IntPtr.Size);
                  var info = new CiWfpFilter { Layer = (layer == V4 ? "V4" : "V6") };
                  IntPtr np = Marshal.ReadIntPtr(f, 16); info.Name = np == IntPtr.Zero ? "" : Marshal.PtrToStringUni(np);
                  int n = Marshal.ReadInt32(f, 112); IntPtr conds = Marshal.ReadIntPtr(f, 120);
                  for (int k = 0; k < n; k++) {
                    IntPtr cp = IntPtr.Add(conds, k * 40);
                    Guid key = (Guid)Marshal.PtrToStructure(cp, typeof(Guid));
                    int vtype = Marshal.ReadInt32(cp, 24);
                    if (key == APPID && vtype == 12) info.App = BlobStr(Marshal.ReadIntPtr(cp, 32));
                    if (key == RPORT && vtype == 2) info.Port = Marshal.ReadInt16(cp, 32) & 0xFFFF;
                  }
                  res.Add(info);
                }
              } finally { FwpmFreeMemory0(ref en); }
            }
          } finally { FwpmFilterDestroyEnumHandle0(h, e); }
        } finally { Marshal.FreeHGlobal(t); }
      }
    } finally { Marshal.FreeHGlobal(prov); FwpmEngineClose0(h); }
    return res;
  }
}
"@ -ErrorAction Stop
    $err = $null
    $filters = [CiWfpAudit]::List([ref]$err)
    if ($err) {
        Add-Result 'F03' 'UNVERIFIED' "WFP enumeration error: $err"
    } else {
        $appMap = @{}
        foreach ($t in $targets) { $id = [CiWfpAudit]::AppIdOf($t); if ($id) { $appMap[$id] = $t } }
        $wfpMissing = @()
        foreach ($id in $appMap.Keys) {
            $mineF = @($filters | Where-Object { $_.App -eq $id })
            $v4Tcp = @($mineF | Where-Object { $_.Layer -eq 'V4' -and $_.Port -eq $ProxyPort }).Count
            $v4Udp = @($mineF | Where-Object { $_.Layer -eq 'V4' -and $_.Port -eq -1 }).Count
            $v6 = @($mineF | Where-Object { $_.Layer -eq 'V6' }).Count
            if ($v4Tcp -lt 2 -or $v4Udp -lt 1 -or $v6 -lt 1) { $wfpMissing += $appMap[$id] }
        }
        if ($wfpMissing.Count -eq 0 -and $appMap.Count -gt 0) { Add-Result 'F03' 'PASS' "All $($appMap.Count) targets have WFP loopback/IPv6 filters for port $ProxyPort" }
        else { Add-Result 'F03' 'FAIL' ('Targets WITHOUT complete WFP filters: ' + ($wfpMissing -join ' | ')) }

        $expected = 4 * $appMap.Count
        $stalePort = @($filters | Where-Object { $_.Layer -eq 'V4' -and $_.Port -ne -1 -and $_.Port -ne $ProxyPort }).Count
        $orphan = @($filters | Where-Object { $_.App -and -not $appMap.ContainsKey($_.App) }).Count
        if ($filters.Count -eq $expected -and $stalePort -eq 0) { Add-Result 'F04' 'PASS' "WFP filter count exact: $($filters.Count) = 4 x $($appMap.Count), no duplicates" }
        else { Add-Result 'F04' 'WARN' "WFP filters total=$($filters.Count) expected=$expected (orphan/old-path=$orphan, other-port=$stalePort)" }
    }
}

$wd = Get-ScheduledTask -TaskName 'ClaudeIsolation-Watchdog' -ErrorAction SilentlyContinue
if ($wd -and $wd.State -eq 'Running' -and $wd.Principal.UserId -match 'SYSTEM') { Add-Result 'F05' 'PASS' 'Watchdog task running as SYSTEM' }
elseif ($wd) { Add-Result 'F05' 'WARN' "Watchdog task state=$($wd.State) user=$($wd.Principal.UserId)" }
else { Add-Result 'F05' 'WARN' 'Watchdog task ClaudeIsolation-Watchdog not installed' }

# =====================================================================
# D. DNS
# =====================================================================
$nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue)
$covered = @()
foreach ($d in $RequiredGuard) {
    $hit = $nrpt | Where-Object { (@($_.Namespace) -contains ".$d" -or @($_.Namespace) -contains $d) -and (@($_.NameServers) -contains '127.0.0.1') }
    if ($hit) { $covered += $d }
}
if ($covered.Count -eq $RequiredGuard.Count) {
    Add-Result 'D01' 'PASS' 'NRPT sends all core Claude domains to 127.0.0.1 (Clash DNS)'
    try {
        $ans = @(Resolve-DnsName -Name 'claude.ai' -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
        if (@($ans | Where-Object { $_ -match '^198\.(18|19)\.' }).Count -gt 0) { Add-Result 'D02' 'PASS' 'System resolver returns a Clash fake-ip for claude.ai' }
        else { Add-Result 'D02' 'WARN' 'NRPT present but claude.ai did not resolve to a fake-ip (check Clash dns.listen / enhanced-mode)' }
    } catch {
        Add-Result 'D02' 'WARN' 'NRPT present but claude.ai lookup failed (fail-closed; check Clash dns.listen)'
    }
} elseif ($covered.Count -eq 0) {
    Add-Result 'D01' 'WARN' 'No NRPT rule: Claude domain lookups go to the router/ISP DNS in plaintext'
} else {
    Add-Result 'D01' 'WARN' ('NRPT covers only: ' + ($covered -join ','))
}

# =====================================================================
# Baseline + summary
# =====================================================================
if ($SaveBaseline) {
    $ok = ($clash -and $clash.group) -and (@($Results | Where-Object { $_.Id -in 'C01', 'C03', 'L02' -and $_.Status -ne 'PASS' }).Count -eq 0)
    if ($ok) {
        [pscustomobject]@{ fingerprint = $clash.group.fingerprint; port = $ProxyPort; savedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') } |
            ConvertTo-Json | Set-Content -LiteralPath $BaselineFile -Encoding ASCII
        Add-Result 'C05' 'PASS' "Baseline saved to $BaselineFile"
    } else {
        Add-Result 'C05' 'FAIL' 'Refused to save baseline: C01/C03/L02 are not all PASS'
    }
}

Write-Output ("Claude isolation verify  {0}  port={1}  admin={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $ProxyPort, $IsAdmin)
Write-Output ''
foreach ($r in ($Results | Sort-Object Id)) { Write-Output ("[{0,-10}] {1}  {2}" -f $r.Status, $r.Id, $r.Detail) }
$fail = @($Results | Where-Object Status -eq 'FAIL').Count
$warn = @($Results | Where-Object Status -eq 'WARN').Count
$unv = @($Results | Where-Object Status -eq 'UNVERIFIED').Count
Write-Output ''
Write-Output ("SUMMARY: FAIL={0} WARN={1} UNVERIFIED={2} PASS={3}" -f $fail, $warn, $unv, @($Results | Where-Object Status -eq 'PASS').Count)
if ($fail -gt 0) { exit 1 } else { exit 0 }
