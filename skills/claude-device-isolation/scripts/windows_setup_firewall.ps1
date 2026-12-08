<#
.SYNOPSIS
  One-shot Windows setup for Claude isolation:
    1. Deploys the Defender + WFP outbound lock by calling windows_apply_firewall.ps1 (same folder), so
       Chrome Beta, Claude Desktop (all Squirrel/MSIX binaries), Claude Code CLI and IDE-extension claude.exe
       can ONLY reach TCP 127.0.0.1:<ProxyPort>.
    2. Merges proxy env keys into the official Claude Code managed policy
         C:\Program Files\ClaudeCode\managed-settings.json
       (backs up the existing file, keeps unrelated keys, keeps upper- AND lower-case env keys, writes
       UTF-8 without BOM; warns if the deprecated ProgramData file exists).
    3. Runs control-verified live checks with explicit PASS / FAIL / UNVERIFIED verdicts.
       For the full invariant audit (Clash listener/group fingerprint, WFP counts, DNS/NRPT, launchers,
       watchdog) run windows_verify_isolation.ps1 afterwards.

  Run in an elevated (Administrator) Windows PowerShell 5.1 window.

.NOTES
  Why not "Defender rules only": Windows Defender Firewall's own WFP sublayer permits loopback traffic at
  maximum weight, so a Defender Block rule for 127.0.0.1:<other ports> never fires. windows_apply_firewall.ps1
  adds a dedicated WFP sublayer for the loopback/IPv6 part.
#>
[CmdletBinding()]
param(
    [int]$ProxyPort = 17990,
    [int]$AltPort = 7897,
    [string]$ExpectCountry = "",
    [string]$ChromeBetaExe = "C:\Program Files\Google\Chrome Beta\Application\chrome.exe",
    [string[]]$ExtraExePaths = @(),
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated (Administrator) PowerShell window."
}

# --- Phase 1-2: Defender carve-out rules + persistent WFP loopback/IPv6 sublayer (atomic, with rollback) ---
$applyScript = Join-Path $PSScriptRoot "windows_apply_firewall.ps1"
if (-not (Test-Path -LiteralPath $applyScript)) {
    throw "windows_apply_firewall.ps1 not found next to this script ($applyScript)."
}
& $applyScript -ProxyPort $ProxyPort -ChromeBetaExe $ChromeBetaExe -ExtraExePaths $ExtraExePaths

# --- Phase 3: Merge official Windows Claude Code managed-settings.json (C:\Program Files\ClaudeCode) ---
# Pitfalls handled here (Windows PowerShell 5.1):
#   - ConvertFrom-Json throws on keys that differ only by case (HTTP_PROXY + http_proxy);
#   - @{} hashtables are case-INsensitive, so writing http_proxy silently overwrites HTTP_PROXY;
#   - Set-Content -Encoding UTF8 writes a BOM.
# => use JavaScriptSerializer (case-sensitive Dictionary) and write UTF-8 without BOM.
$managedDir = "C:\Program Files\ClaudeCode"
$managedPath = Join-Path $managedDir "managed-settings.json"
$legacyPath = "C:\ProgramData\ClaudeCode\managed-settings.json"
if (Test-Path -LiteralPath $legacyPath) {
    Write-Warning "Deprecated legacy file exists at $legacyPath (no longer read by current Claude Code; remove it after verifying $managedPath)."
}

Add-Type -AssemblyName System.Web.Extensions
$ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$ser.MaxJsonLength = 16MB

New-Item -ItemType Directory -Force -Path $managedDir | Out-Null
$root = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
if (Test-Path -LiteralPath $managedPath) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    Copy-Item -LiteralPath $managedPath -Destination "$managedPath.bak.$stamp" -Force
    $raw = [System.IO.File]::ReadAllText($managedPath).TrimStart([char]0xFEFF)
    if ($raw.Trim()) {
        $parsed = $ser.DeserializeObject($raw)
        if ($parsed -isnot [System.Collections.IDictionary]) {
            throw "Existing $managedPath is not a JSON object; left untouched (backup: $managedPath.bak.$stamp)."
        }
        $root = $parsed
    }
}
$envDict = $null
if ($root.ContainsKey("env") -and $root["env"] -is [System.Collections.IDictionary]) { $envDict = $root["env"] }
else { $envDict = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal) }

$proxyUrl = "http://127.0.0.1:$ProxyPort"
foreach ($k in "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") { $envDict[$k] = $proxyUrl }
foreach ($k in "NO_PROXY", "no_proxy") { $envDict[$k] = "127.0.0.1,localhost" }
$envDict["CLAUDE_CODE_PROXY_RESOLVES_HOSTS"] = "1"
$root["env"] = $envDict
$root["disableDeepLinkRegistration"] = $true

$tmpJson = "$managedPath.tmp"
[System.IO.File]::WriteAllText($tmpJson, $ser.Serialize($root), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmpJson -Destination $managedPath -Force
Write-Host "[OK] Merged proxy env into $managedPath (verify inside Claude Code CLI using /status)." -ForegroundColor Green

# --- Phase 4: Control-verified live enforcement checks (Chrome Beta as the firewalled probe) ---
if (-not $SkipVerify -and (Test-Path -LiteralPath $ChromeBetaExe)) {
    Write-Host "`n=== Control Reachability & 3-Way Firewall Verification ===" -ForegroundColor Cyan
    $traceUrl = "https://www.cloudflare.com/cdn-cgi/trace"
    $failCount = 0
    $unverCount = 0

    # Judge by EXPECTED CONTENT (loc=XX), never by "page has content": a blocked headless load can still
    # dump an error page DOM.
    function Get-TraceLoc([string]$Text) {
        $m = [regex]::Match([string]$Text, 'loc=([A-Z]{2})')
        if ($m.Success) { return $m.Groups[1].Value } else { return "" }
    }
    function Invoke-CurlTrace([string]$Proxy) {
        $a = @("-sS", "--max-time", "10")
        if ($Proxy) { $a += @("-x", $Proxy) } else { $a += @("--noproxy", "*") }
        $a += $traceUrl
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        try { $t = (& "$env:SystemRoot\System32\curl.exe" @a 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
        return (Get-TraceLoc $t)
    }
    function Invoke-ChromeTrace([string[]]$ExtraArgs) {
        $tmp = Join-Path $env:TEMP ("claude_fw_test_" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        $argList = @("--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--user-data-dir=`"$tmp`"", "--dump-dom", "--timeout=8000") + $ExtraArgs + @($traceUrl)
        try {
            $p = Start-Process -FilePath $ChromeBetaExe -ArgumentList $argList -RedirectStandardOutput "$tmp.out" -RedirectStandardError "$tmp.err" -PassThru
            if (-not $p.WaitForExit(40000)) { try { $p.Kill() } catch {} }
            Start-Sleep -Milliseconds 800
            $text = if (Test-Path -LiteralPath "$tmp.out") { Get-Content -Raw -LiteralPath "$tmp.out" } else { "" }
            return (Get-TraceLoc $text)
        } finally {
            Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
            Remove-Item -Force -LiteralPath "$tmp.out", "$tmp.err" -ErrorAction SilentlyContinue
        }
    }

    $cAllow = Invoke-CurlTrace "http://127.0.0.1:$ProxyPort"
    $cAlt = Invoke-CurlTrace "http://127.0.0.1:$AltPort"
    $cDirect = Invoke-CurlTrace ""
    # The direct control's IP is intentionally never printed.
    Write-Host ("  [CONTROL] 127.0.0.1:{0} loc='{1}'" -f $ProxyPort, $cAllow)
    Write-Host ("  [CONTROL] 127.0.0.1:{0} reachable={1}" -f $AltPort, [bool]$cAlt)
    Write-Host ("  [CONTROL] direct reachable={0}" -f [bool]$cDirect)

    # 1. Allowed port
    $b = Invoke-ChromeTrace @("--proxy-server=http://127.0.0.1:$ProxyPort")
    if (-not $cAllow) {
        Write-Host "  [UNVERIFIED] Browser ALLOW 127.0.0.1:$ProxyPort (control proxy unreachable)" -ForegroundColor Yellow; $unverCount++
    } elseif ($b -and (-not $ExpectCountry -or $b -eq $ExpectCountry.ToUpper())) {
        Write-Host "  [PASS]       Browser ALLOW 127.0.0.1:$ProxyPort -> loc=$b" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser ALLOW 127.0.0.1:$ProxyPort -> '$b' (expected '$ExpectCountry')" -ForegroundColor Red; $failCount++
    }

    # 2. Wrong loopback port (must be blocked - needs the WFP sublayer)
    $b = Invoke-ChromeTrace @("--proxy-server=http://127.0.0.1:$AltPort")
    if (-not $cAlt) {
        Write-Host "  [UNVERIFIED] Browser BLOCK loopback 127.0.0.1:$AltPort (control $AltPort unreachable)" -ForegroundColor Yellow; $unverCount++
    } elseif (-not $b) {
        Write-Host "  [PASS]       Browser BLOCK loopback 127.0.0.1:$AltPort (blocked while control succeeded)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser BLOCK loopback 127.0.0.1:$AltPort LEAKED -> loc=$b" -ForegroundColor Red; $failCount++
    }

    # 3. Direct public outbound (must be blocked)
    $b = Invoke-ChromeTrace @("--no-proxy-server")
    if (-not $cDirect) {
        Write-Host "  [UNVERIFIED] Browser BLOCK direct public outbound (control direct probe failed)" -ForegroundColor Yellow; $unverCount++
    } elseif (-not $b) {
        Write-Host "  [PASS]       Browser BLOCK direct public outbound (blocked while control succeeded)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser BLOCK direct public outbound LEAKED!" -ForegroundColor Red; $failCount++
    }

    Write-Host "`nVerdict: FAIL=$failCount, UNVERIFIED=$unverCount"
    Write-Host "Next: run windows_verify_isolation.ps1 -ProxyPort $ProxyPort -ExpectCountry <CC> -SaveBaseline on this known-good state,"
    Write-Host "      launch Claude Desktop & Claude Code CLI, check '/status' for the policy source, and test proxy-OFF fail-closed."
}
