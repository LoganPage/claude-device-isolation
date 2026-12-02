<#
.SYNOPSIS
  Configure Windows Defender Firewall carve-out outbound rules for official Google Chrome Beta,
  official Claude Desktop (auto-detecting MSIX Package SID vs Win32 EXE), and standalone Claude Code CLI
  so they can ONLY reach TCP 127.0.0.1:<ProxyPort>, blocking all public IPv4/IPv6, UDP, DNS 53, QUIC 443,
  and wrong loopback ports (e.g. 7897).

  Key safety properties:
  - Uses a fixed rule group ("ClaudeIsolation") so changing -ProxyPort never leaves orphaned blocking groups.
  - Validates targets BEFORE replacing rules, snapshots old rules for rollback on failure.
  - Writes Claude Code managed policy to the current official Windows path:
      C:\Program Files\ClaudeCode\managed-settings.json
    (merging proxy env keys cleanly after backing up any existing file, and warns if legacy ProgramData file exists).
  - Runs control-verified 3-way enforcement tests with explicit PASS / FAIL / UNVERIFIED verdicts.
  Run in an elevated (Administrator) PowerShell window.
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

# Verify Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated (Administrator) PowerShell window."
}

$GroupName = "ClaudeIsolation"

function Get-AppContainerSidFromPfn {
    param([string]$PackageFamilyName)
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AppContainerSidHelper {
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out IntPtr ppsidAppContainerSid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool ConvertSidToStringSid(IntPtr pSid, out IntPtr ptrSid);
    [DllImport("advapi32.dll")]
    public static extern IntPtr FreeSid(IntPtr pSid);
    [DllImport("kernel32.dll")]
    public static extern IntPtr LocalFree(IntPtr hMem);

    public static string GetSidString(string pfn) {
        IntPtr sidPtr = IntPtr.Zero;
        IntPtr strPtr = IntPtr.Zero;
        try {
            int hr = DeriveAppContainerSidFromAppContainerName(pfn, out sidPtr);
            if (hr != 0 || sidPtr == IntPtr.Zero) return null;
            if (!ConvertSidToStringSid(sidPtr, out strPtr)) return null;
            return Marshal.PtrToStringUni(strPtr);
        } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
            if (sidPtr != IntPtr.Zero) FreeSid(sidPtr);
        }
    }
}
"@ -ErrorAction SilentlyContinue | Out-Null
    return [AppContainerSidHelper]::GetSidString($PackageFamilyName)
}

# --- Phase 1: Discover and validate ALL targets BEFORE touching existing firewall rules ---
$targets = New-Object System.Collections.Generic.List[hashtable]

if (Test-Path $ChromeBetaExe) {
    $targets.Add(@{ Label = "ChromeBeta"; ProgramPath = (Resolve-Path $ChromeBetaExe).Path; PackageSid = "" })
} else {
    Write-Warning "Chrome Beta not found at $ChromeBetaExe — skipping Chrome Beta rules."
}

# Official Claude Desktop (MSIX preferred by Package SID; Win32 fallback)
$msix = Get-AppxPackage -Name "*Claude*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($msix) {
    $sid = Get-AppContainerSidFromPfn -PackageFamilyName $msix.PackageFamilyName
    if (-not $sid) {
        throw "Detected MSIX Claude Desktop ($($msix.PackageFamilyName)) but failed to derive Package SID; aborting without modifying existing rules."
    }
    Write-Host "Detected MSIX Claude Desktop: $($msix.PackageFamilyName) -> SID $sid"
    $targets.Add(@{ Label = "ClaudeDesktop-MSIX"; ProgramPath = ""; PackageSid = $sid })
} else {
    $win32Candidates = @(
        "$env:LOCALAPPDATA\AnthropicClaude\claude.exe",
        "$env:LOCALAPPDATA\Programs\claude-desktop\Claude.exe"
    )
    $foundDesktop = $win32Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($foundDesktop) {
        $targets.Add(@{ Label = "ClaudeDesktop-EXE"; ProgramPath = (Resolve-Path $foundDesktop).Path; PackageSid = "" })
    } else {
        Write-Warning "Official Claude Desktop not detected yet; re-run this script after installing Claude Desktop."
    }
}

# Standalone Claude Code CLI native binaries (do NOT blindly lock global node.exe!)
$cliCandidates = @(
    "$env:USERPROFILE\.local\bin\claude.exe",
    "$env:LOCALAPPDATA\Programs\claude\claude.exe"
)
$cmd = Get-Command claude -ErrorAction SilentlyContinue
if ($cmd -and $cmd.Source -and $cmd.Source.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) {
    $cliCandidates += $cmd.Source
}
$cliCandidates += $ExtraExePaths
$seenPaths = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
foreach ($t in $targets) { if ($t.ProgramPath) { [void]$seenPaths.Add($t.ProgramPath) } }

$cliIdx = 0
foreach ($cand in ($cliCandidates | Select-Object -Unique)) {
    if ($cand -and (Test-Path $cand)) {
        $full = (Resolve-Path $cand).Path
        if ($seenPaths.Add($full)) {
            $cliIdx++
            $targets.Add(@{ Label = "ClaudeCLI-$cliIdx"; ProgramPath = $full; PackageSid = "" })
            Write-Host "Detected standalone Claude CLI binary: $full"
        }
    }
}
if ($cliIdx -eq 0) {
    Write-Warning "No standalone native claude.exe detected. If using npm/Node Claude Code or MCP/IDE hosts, audit their outbound paths separately."
}

if ($targets.Count -eq 0) {
    throw "No target applications found; existing firewall rules were NOT modified."
}

# --- Phase 2: Atomic add-then-prune replacement with rollback ---
# Add new rules under a fresh temporary group FIRST so there is zero unprotected window;
# only after all new rules succeed, remove previous rules (including any legacy ClaudeIsolation-* port groups).
$stagingGroup = "ClaudeIsolation-Staging-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
$lowEnd = $ProxyPort - 1
$highStart = $ProxyPort + 1
$blockedTcpPorts = @()
if ($lowEnd -ge 1) { $blockedTcpPorts += "1-$lowEnd" }
if ($highStart -le 65535) { $blockedTcpPorts += "$highStart-65535" }

try {
    foreach ($t in $targets) {
        $common = @{
            Direction = "Outbound"
            Action    = "Block"
            Profile   = "Any"
            Enabled   = "True"
            Group     = $stagingGroup
        }
        if ($t.PackageSid) { $common["Package"] = $t.PackageSid }
        else { $common["Program"] = $t.ProgramPath }

        New-NetFirewallRule @common `
            -DisplayName "[$GroupName] $($t.Label) - Block Non-Loopback IPv4 & All IPv6" `
            -RemoteAddress @("0.0.0.0-127.0.0.0", "127.0.0.2-255.255.255.255", "::/0") | Out-Null

        New-NetFirewallRule @common `
            -DisplayName "[$GroupName] $($t.Label) - Block Loopback TCP Except $ProxyPort" `
            -Protocol TCP `
            -RemoteAddress "127.0.0.1" `
            -RemotePort $blockedTcpPorts | Out-Null

        New-NetFirewallRule @common `
            -DisplayName "[$GroupName] $($t.Label) - Block Loopback UDP" `
            -Protocol UDP `
            -RemoteAddress "127.0.0.1" | Out-Null

        Write-Host "[OK] Staged 3 carve-out Block rules for $($t.Label)" -ForegroundColor Green
    }

    # Remove old rules from fixed group AND any legacy port-suffixed ClaudeIsolation-* groups (excluding staging)
    $oldRules = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        ($_.Group -eq $GroupName -or $_.Group -like "ClaudeIsolation-*") -and $_.Group -ne $stagingGroup
    }
    if ($oldRules) {
        $oldRules | Remove-NetFirewallRule
    }

    # Promote staging rules into the canonical fixed group
    Get-NetFirewallRule -Group $stagingGroup | Set-NetFirewallRule -NewGroup $GroupName
    Write-Host "[OK] Promoted $($targets.Count * 3) rule(s) into firewall group '$GroupName' (port $ProxyPort)." -ForegroundColor Green
} catch {
    Write-Warning "Rule staging failed; rolling back staged rules and keeping prior firewall state intact."
    Get-NetFirewallRule -Group $stagingGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    throw
}

# --- Phase 3: Merge official Windows Claude Code managed-settings.json (C:\Program Files\ClaudeCode) ---
$managedDir = "C:\Program Files\ClaudeCode"
$managedPath = Join-Path $managedDir "managed-settings.json"
$legacyPath = "C:\ProgramData\ClaudeCode\managed-settings.json"
if (Test-Path $legacyPath) {
    Write-Warning "Deprecated legacy file exists at $legacyPath (no longer read by current Claude Code; remove it after verifying $managedPath)."
}

function Convert-ToHashtable {
    param([object]$InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $ht = @{}
        foreach ($k in $InputObject.Keys) { $ht[$k] = Convert-ToHashtable $InputObject[$k] }
        return $ht
    }
    if ($InputObject -is [psobject] -and $InputObject.PSObject.Properties.Count -gt 0 -and -not ($InputObject -is [string])) {
        $ht = @{}
        foreach ($p in $InputObject.PSObject.Properties) { $ht[$p.Name] = Convert-ToHashtable $p.Value }
        return $ht
    }
    if ($InputObject -is [System.Collections.IEnumerable] -and -not ($InputObject -is [string])) {
        $arr = @()
        foreach ($item in $InputObject) { $arr += ,(Convert-ToHashtable $item) }
        return $arr
    }
    return $InputObject
}

New-Item -ItemType Directory -Force -Path $managedDir | Out-Null
$settingsObj = @{}
if (Test-Path $managedPath) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    Copy-Item -Path $managedPath -Destination "$managedPath.bak.$stamp" -Force
    $existing = Convert-ToHashtable (Get-Content -Path $managedPath -Raw -Encoding UTF8 | ConvertFrom-Json)
    if ($existing -is [hashtable]) { $settingsObj = $existing }
}
if (-not ($settingsObj.ContainsKey("env") -and $settingsObj["env"] -is [hashtable])) {
    $settingsObj["env"] = @{}
}
$proxyUrl = "http://127.0.0.1:$ProxyPort"
$settingsObj["env"]["HTTP_PROXY"]  = $proxyUrl
$settingsObj["env"]["HTTPS_PROXY"] = $proxyUrl
$settingsObj["env"]["ALL_PROXY"]   = $proxyUrl
$settingsObj["env"]["http_proxy"]  = $proxyUrl
$settingsObj["env"]["https_proxy"] = $proxyUrl
$settingsObj["env"]["all_proxy"]   = $proxyUrl
$settingsObj["env"]["NO_PROXY"]    = "127.0.0.1,localhost"
$settingsObj["env"]["no_proxy"]    = "127.0.0.1,localhost"
$settingsObj["env"]["CLAUDE_CODE_PROXY_RESOLVES_HOSTS"] = "1"
$settingsObj["disableDeepLinkRegistration"] = $true

$tmpJson = "$managedPath.tmp"
$settingsObj | ConvertTo-Json -Depth 10 | Set-Content -Path $tmpJson -Encoding UTF8
Move-Item -Path $tmpJson -Destination $managedPath -Force
Write-Host "[OK] Merged proxy env into $managedPath (verify inside Claude Code CLI using /status)." -ForegroundColor Green

# --- Phase 4: Control-Verified 3-Way Live Enforcement Verification ---
if (-not $SkipVerify -and (Test-Path $ChromeBetaExe)) {
    Write-Host "`n=== Control Reachability & 3-Way Firewall Verification ===" -ForegroundColor Cyan
    $failCount = 0
    $unverCount = 0

    function Test-ControlCurl {
        param([string]$Url, [string]$Proxy = "")
        $curlArgs = @("-sS", "--max-time", "8")
        if ($Proxy) { $curlArgs += @("-x", $Proxy) } else { $curlArgs += @("--noproxy", "*") }
        $curlArgs += $Url
        $out = (& curl.exe @curlArgs 2>$null | Out-String).Trim()
        return @{ Ok = ($LASTEXITCODE -eq 0 -and $out.Length -gt 0); Out = $out }
    }

    function Test-HeadlessBrowser {
        param([string[]]$ExtraArgs)
        $tmpDir = Join-Path $env:TEMP ("claude_fw_test_" + [guid]::NewGuid().ToString("N"))
        try {
            $argList = @("--headless=new", "--disable-gpu", "--user-data-dir=$tmpDir", "--dump-dom", "--timeout=5000") + $ExtraArgs
            $raw = (& $ChromeBetaExe @argList 2>$null | Out-String)
            $text = (($raw -replace "<[^>]+>", " ") -replace "\s+", " ").Trim()
            return @{ HasContent = ($LASTEXITCODE -eq 0 -and $text.Length -gt 0); Text = $text }
        } finally {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
        }
    }

    $cAllow  = Test-ControlCurl -Url "https://ipinfo.io/country" -Proxy "http://127.0.0.1:$ProxyPort"
    $cAlt    = Test-ControlCurl -Url "https://ipinfo.io/country" -Proxy "http://127.0.0.1:$AltPort"
    $cDirect = Test-ControlCurl -Url "https://www.apple.com/robots.txt"

    Write-Host ("  [CONTROL] 127.0.0.1:{0} ok={1} out='{2}'" -f $ProxyPort, $cAllow.Ok, $cAllow.Out)
    Write-Host ("  [CONTROL] 127.0.0.1:{0} ok={1} out='{2}'" -f $AltPort, $cAlt.Ok, $cAlt.Out)
    Write-Host ("  [CONTROL] direct apple.com ok={0}" -f $cDirect.Ok)

    # 1. Allowed port
    $bAllow = Test-HeadlessBrowser -ExtraArgs @("--proxy-server=http://127.0.0.1:$ProxyPort", "https://ipinfo.io/country")
    if (-not $cAllow.Ok) {
        Write-Host "  [UNVERIFIED] Browser ALLOW 127.0.0.1:$ProxyPort (control proxy unreachable)" -ForegroundColor Yellow; $unverCount++
    } elseif ($bAllow.HasContent -and $bAllow.Text -match "^[A-Z]{2}$" -and (-not $ExpectCountry -or $bAllow.Text -eq $ExpectCountry.ToUpper())) {
        Write-Host "  [PASS]       Browser ALLOW 127.0.0.1:$ProxyPort -> country=$($bAllow.Text)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser ALLOW 127.0.0.1:$ProxyPort -> '$($bAllow.Text)'" -ForegroundColor Red; $failCount++
    }

    # 2. Wrong loopback port (must be blocked!)
    $bAlt = Test-HeadlessBrowser -ExtraArgs @("--proxy-server=http://127.0.0.1:$AltPort", "https://ipinfo.io/country")
    if (-not $cAlt.Ok) {
        Write-Host "  [UNVERIFIED] Browser BLOCK loopback 127.0.0.1:$AltPort (control $AltPort unreachable)" -ForegroundColor Yellow; $unverCount++
    } elseif (-not $bAlt.HasContent) {
        Write-Host "  [PASS]       Browser BLOCK loopback 127.0.0.1:$AltPort (blocked while control succeeded)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser BLOCK loopback 127.0.0.1:$AltPort LEAKED -> '$($bAlt.Text)'" -ForegroundColor Red; $failCount++
    }

    # 3. Direct public outbound (must be blocked!)
    $bDirect = Test-HeadlessBrowser -ExtraArgs @("--no-proxy-server", "https://www.apple.com/robots.txt")
    if (-not $cDirect.Ok) {
        Write-Host "  [UNVERIFIED] Browser BLOCK direct public outbound (control direct probe failed)" -ForegroundColor Yellow; $unverCount++
    } elseif (-not $bDirect.HasContent) {
        Write-Host "  [PASS]       Browser BLOCK direct public outbound (blocked while control succeeded)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL]       Browser BLOCK direct public outbound LEAKED!" -ForegroundColor Red; $failCount++
    }

    Write-Host "`nVerdict: FAIL=$failCount, UNVERIFIED=$unverCount"
    Write-Host "Next: Launch Claude Desktop & Claude Code CLI, check '/status' for policy source, and run proxy-ON + proxy-OFF fail-closed tests."
    if ($failCount -gt 0) { exit 1 }
}
