<#
.SYNOPSIS
  Configure Windows Defender Firewall carve-out outbound rules for official Google Chrome Beta
  and official Claude Desktop (auto-detecting MSIX Package SID vs Win32 EXE) so they can ONLY
  reach TCP 127.0.0.1:<ProxyPort>, blocking all public IPv4/IPv6, UDP, DNS 53, QUIC 443, and
  even wrong loopback ports (e.g. 7897). Run as Administrator.
#>
[CmdletBinding()]
param(
    [int]$ProxyPort = 17990,
    [int]$AltPort = 7897,
    [string]$ChromeBetaExe = "C:\Program Files\Google\Chrome Beta\Application\chrome.exe",
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"

# Verify Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated (Administrator) PowerShell window."
}

$GroupName = "ClaudeIsolation-$ProxyPort"

# Remove previous rules from this group (idempotent)
Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule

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

function Add-CarveOutRules {
    param(
        [string]$Label,
        [string]$ProgramPath = "",
        [string]$PackageSid = ""
    )
    $common = @{
        Direction = "Outbound"
        Action    = "Block"
        Profile   = "Any"
        Enabled   = "True"
        Group     = $GroupName
    }
    if ($PackageSid) {
        $common["Package"] = $PackageSid
    } elseif ($ProgramPath) {
        $common["Program"] = $ProgramPath
    } else {
        throw "Either ProgramPath or PackageSid must be specified."
    }

    $lowEnd = $ProxyPort - 1
    $highStart = $ProxyPort + 1
    $blockedTcpPorts = @()
    if ($lowEnd -ge 1) { $blockedTcpPorts += "1-$lowEnd" }
    if ($highStart -le 65535) { $blockedTcpPorts += "$highStart-65535" }

    # 1. Block all non-127.0.0.1 IPv4 and all IPv6 (any protocol/port)
    New-NetFirewallRule @common `
        -DisplayName "[$GroupName] $Label - Block Non-Loopback IPv4 & All IPv6" `
        -RemoteAddress @("0.0.0.0-127.0.0.0", "127.0.0.2-255.255.255.255", "::/0") | Out-Null

    # 2. Block 127.0.0.1 TCP on all ports except $ProxyPort
    New-NetFirewallRule @common `
        -DisplayName "[$GroupName] $Label - Block Loopback TCP Except $ProxyPort" `
        -Protocol TCP `
        -RemoteAddress "127.0.0.1" `
        -RemotePort $blockedTcpPorts | Out-Null

    # 3. Block 127.0.0.1 UDP on all ports
    New-NetFirewallRule @common `
        -DisplayName "[$GroupName] $Label - Block Loopback UDP" `
        -Protocol UDP `
        -RemoteAddress "127.0.0.1" | Out-Null

    Write-Host "[OK] Added 3 carve-out Block rules for $Label" -ForegroundColor Green
}

# 1. Google Chrome Beta
if (Test-Path $ChromeBetaExe) {
    Add-CarveOutRules -Label "ChromeBeta" -ProgramPath $ChromeBetaExe
} else {
    Write-Warning "Chrome Beta not found at $ChromeBetaExe — skipping Chrome Beta rules."
}

# 2. Official Claude Desktop (MSIX preferred by Package SID; Win32 fallback)
$msix = Get-AppxPackage -Name "*Claude*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($msix) {
    $sid = Get-AppContainerSidFromPfn -PackageFamilyName $msix.PackageFamilyName
    if ($sid) {
        Write-Host "Detected MSIX Claude Desktop: $($msix.PackageFamilyName) -> SID $sid"
        Add-CarveOutRules -Label "ClaudeDesktop-MSIX" -PackageSid $sid
    } else {
        Write-Warning "Could not derive Package SID for $($msix.PackageFamilyName)."
    }
} else {
    $win32Candidates = @(
        "$env:LOCALAPPDATA\AnthropicClaude\claude.exe",
        "$env:LOCALAPPDATA\Programs\claude-desktop\Claude.exe"
    )
    $foundExe = $win32Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($foundExe) {
        Add-CarveOutRules -Label "ClaudeDesktop-EXE" -ProgramPath $foundExe
    } else {
        Write-Warning "Official Claude Desktop not detected yet; re-run this script after installing Claude Desktop."
    }
}

# 3. Update system-level Claude Code managed-settings.json
$managedDir = "C:\ProgramData\ClaudeCode"
New-Item -ItemType Directory -Force -Path $managedDir | Out-Null
$managedJson = @{
    env = @{
        HTTP_PROXY  = "http://127.0.0.1:$ProxyPort"
        HTTPS_PROXY = "http://127.0.0.1:$ProxyPort"
        ALL_PROXY   = "http://127.0.0.1:$ProxyPort"
        http_proxy  = "http://127.0.0.1:$ProxyPort"
        https_proxy = "http://127.0.0.1:$ProxyPort"
        all_proxy   = "http://127.0.0.1:$ProxyPort"
        NO_PROXY    = "127.0.0.1,localhost"
        no_proxy    = "127.0.0.1,localhost"
        CLAUDE_CODE_PROXY_RESOLVES_HOSTS = "1"
    }
    disableDeepLinkRegistration = $true
} | ConvertTo-Json -Depth 4
Set-Content -Path "$managedDir\managed-settings.json" -Value $managedJson -Encoding UTF8
Write-Host "[OK] Wrote $managedDir\managed-settings.json -> 127.0.0.1:$ProxyPort" -ForegroundColor Green

# 4. 3-way Live Verification
if (-not $SkipVerify -and (Test-Path $ChromeBetaExe)) {
    Write-Host "`n=== 3-Way Headless Chrome Beta Firewall Verification ===" -ForegroundColor Cyan
    $cases = @(
        @{ Name = "ALLOW  127.0.0.1:$ProxyPort -> ipinfo.io/country"; Args = @("--proxy-server=http://127.0.0.1:$ProxyPort", "https://ipinfo.io/country") },
        @{ Name = "BLOCK  127.0.0.1:$AltPort  -> ipinfo.io/country";  Args = @("--proxy-server=http://127.0.0.1:$AltPort", "https://ipinfo.io/country") },
        @{ Name = "BLOCK  direct no-proxy     -> 1.1.1.1/cdn-cgi/trace"; Args = @("--no-proxy-server", "https://1.1.1.1/cdn-cgi/trace") }
    )
    foreach ($c in $cases) {
        $tmpDir = Join-Path $env:TEMP ("claude_fw_test_" + [guid]::NewGuid().ToString("N"))
        try {
            $argList = @("--headless=new", "--disable-gpu", "--user-data-dir=$tmpDir", "--dump-dom", "--timeout=5000") + $c.Args
            $out = & $ChromeBetaExe @argList 2>$null | Out-String
            $clean = ($out -replace "\s+", " ").Trim()
            if ($clean.Length -gt 100) { $clean = $clean.Substring(0, 100) }
            Write-Host ("  [{0}] len={1} out='{2}'" -f $c.Name, $out.Length, $clean)
        } finally {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
        }
    }
}
