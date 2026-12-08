<#
.SYNOPSIS
  SYSTEM-level watchdog that closes the "auto-update gap" of path-bound firewall rules.

  Claude Desktop (Squirrel) installs every update into a NEW app-<version>\ folder, and Claude Desktop
  downloads new Claude Code builds into new version folders. Path-bound Defender/WFP rules do not cover
  those new executables until windows_apply_firewall.ps1 runs again - and "Restart to update",
  claude:// deep links and login auto-start all bypass the fail-closed launcher.

  This watchdog subscribes to Win32_ProcessStartTrace (plus a full scan every 60 s). When a Claude-family
  process (or Chrome Beta) runs from a path that is NOT in the "ClaudeIsolation" firewall group, it:
    1. kills every process from that path (fail-closed),
    2. re-runs windows_apply_firewall.ps1 -UserProfile <profile> to bind the new binaries,
    3. logs to C:\ProgramData\ClaudeIsolation\watchdog.log and shows a msg.exe notice.
  Regular Google Chrome and unrelated processes are never touched.

  Residual window: event delivery takes up to a few seconds; keep the proxy-side fallback rules
  (PROCESS-PATH-REGEX -> Claude group) and the Clash Verge system-proxy guard enabled for that window.

.EXAMPLE
  # Copy this script and windows_apply_firewall.ps1 to C:\Program Files\ClaudeIsolation\, then (elevated):
  $act  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\Program Files\ClaudeIsolation\windows_watchdog.ps1" -UserProfile "C:\Users\<you>" -ProxyPort 17990'
  $trg  = New-ScheduledTaskTrigger -AtStartup
  $prin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $set  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName 'ClaudeIsolation-Watchdog' -Action $act -Trigger $trg -Principal $prin -Settings $set
  Start-ScheduledTask -TaskName 'ClaudeIsolation-Watchdog'

  Self-test (loopback only): copy C:\Windows\System32\PING.EXE to %TEMP%\wdtest\claude.exe, run
  "%TEMP%\wdtest\claude.exe -n 60 127.0.0.1"; it must be killed within seconds and logged.
#>
param(
    # Profile whose Claude binaries are protected. Required because the task runs as SYSTEM.
    [Parameter(Mandatory = $true)][string]$UserProfile,
    [int]$ProxyPort = 17990,
    [string]$ApplyScript = 'C:\Program Files\ClaudeIsolation\windows_apply_firewall.ps1'
)

$ErrorActionPreference = 'Continue'
$GroupName = 'ClaudeIsolation'
$LogDir = 'C:\ProgramData\ClaudeIsolation'
$LogPath = Join-Path $LogDir 'watchdog.log'
$ChromeBetaPath = 'C:\Program Files\Google\Chrome Beta\Application\chrome.exe'
$MsgExe = Join-Path $env:SystemRoot 'System32\msg.exe'

if (-not (Test-Path -LiteralPath $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

function Write-WatchdogLog([string]$PathText, [string]$ActionText) {
    $line = '[{0}] path="{1}" action="{2}"' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $PathText, $ActionText
    try {
        Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    } catch { }
}

$dirPrefixes = @(
    ((Join-Path $UserProfile 'AppData\Local\AnthropicClaude\').ToLowerInvariant()),
    ((Join-Path $UserProfile 'AppData\Roaming\Claude\claude-code\').ToLowerInvariant())
)
$ideRegex = '^' + [regex]::Escape($UserProfile) + '\\(\.vscode|\.cursor|\.windsurf)\\extensions\\anthropic\.claude-code-[^\\]+\\'
$nameRegex = '^(claude|claude-desktop|cowork-svc|chrome-native-host|claude-ssh-.*|github-mcp-server)\.exe$'

function Test-IsClaudeFamilyProcess([string]$ProcName, [string]$ExePath) {
    if (-not $ExePath) { return $false }
    $normPath = $ExePath.Trim()
    $lowerPath = $normPath.ToLowerInvariant()

    # Never match regular Google Chrome
    if ($lowerPath.StartsWith('c:\program files\google\chrome\') -or $lowerPath.StartsWith('c:\program files (x86)\google\chrome\')) {
        return $false
    }

    if ($lowerPath -eq $ChromeBetaPath.ToLowerInvariant()) {
        return $true
    }
    if ($ProcName -and ($ProcName -imatch $nameRegex)) {
        return $true
    }
    foreach ($prefix in $dirPrefixes) {
        if ($lowerPath.StartsWith($prefix)) {
            return $true
        }
    }
    if ($normPath -imatch $ideRegex) {
        return $true
    }
    return $false
}

function Get-BoundProgramSet {
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try {
        $regKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
        $props = Get-ItemProperty -LiteralPath $regKey -ErrorAction Stop
        $ctxMarker = "EmbedCtxt=$GroupName|"
        foreach ($prop in $props.PSObject.Properties) {
            $v = [string]$prop.Value
            if ($v.Contains($ctxMarker) -and $v.Contains('Active=TRUE|') -and $v.Contains('Action=Block|') -and $v.Contains('Dir=Out|')) {
                if ($v -match '\|App=([^|]+)\|') {
                    [void]$set.Add($matches[1].Trim())
                }
            }
        }
        return $set
    } catch { }

    # Fallback to NetSecurity cmdlets if registry query fails
    try {
        $progs = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue |
            Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Program
        foreach ($p in $progs) {
            if ($p -and $p -ne 'Any') { [void]$set.Add($p.Trim()) }
        }
    } catch { }
    return $set
}

function Handle-UnboundPath([string]$ExePath) {
    # 1. Stop all processes from this executable path immediately
    $stoppedPids = [System.Collections.Generic.List[int]]::new()
    try {
        $allProcs = Get-Process -ErrorAction SilentlyContinue
        foreach ($p in $allProcs) {
            $pPath = $null
            try { $pPath = $p.Path } catch { }
            if ($pPath -and ($pPath.Trim() -ieq $ExePath)) {
                try {
                    Stop-Process -Id $p.Id -Force -ErrorAction Stop
                    $stoppedPids.Add([int]$p.Id)
                } catch { }
            }
        }
    } catch { }
    Write-WatchdogLog $ExePath ("INTERCEPTED_AND_KILLED pids=" + ($stoppedPids -join ','))

    # 2. Attempt to re-bind firewall via windows_apply_firewall.ps1 (stay fail-closed if it fails)
    try {
        & $ApplyScript -ProxyPort $ProxyPort -UserProfile $UserProfile *>$null
        Write-WatchdogLog $ExePath 'REBIND_APPLIED'
    } catch {
        Write-WatchdogLog $ExePath ("REBIND_FAILED err=" + $_.Exception.Message)
    }

    # 3. Notify interactive desktop sessions
    try {
        & $MsgExe * 'Claude isolation watchdog: an unbound (newly updated) Claude binary was blocked and the firewall was re-bound. Re-open Claude via the fail-closed launcher shortcut.' 2>$null | Out-Null
    } catch { }
}

function Invoke-CheckSingleProcess([int]$ProcessId, [string]$ProcName) {
    $exePath = $null
    try {
        $gp = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        if ($gp) { $exePath = $gp.Path }
    } catch { }
    if (-not $exePath) { return }
    if (-not (Test-IsClaudeFamilyProcess $ProcName $exePath)) { return }

    $bound = Get-BoundProgramSet
    if (-not $bound.Contains($exePath.Trim())) {
        Handle-UnboundPath $exePath.Trim()
    }
}

function Invoke-FullScan {
    $allProcs = Get-Process -ErrorAction SilentlyContinue
    $candidates = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $allProcs) {
        $pPath = $null
        try { $pPath = $p.Path } catch { }
        if (-not $pPath) { continue }
        $pName = $p.ProcessName + '.exe'
        if (Test-IsClaudeFamilyProcess $pName $pPath) {
            $candidates.Add($pPath.Trim())
        }
    }
    if ($candidates.Count -eq 0) { return }

    $bound = Get-BoundProgramSet
    $unboundPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ep in $candidates) {
        if (-not $bound.Contains($ep)) {
            [void]$unboundPaths.Add($ep)
        }
    }
    foreach ($up in $unboundPaths) {
        Handle-UnboundPath $up
    }
}

Write-WatchdogLog 'ClaudeIsolation-Watchdog' "STARTED userProfile=$UserProfile port=$ProxyPort"

$sourceId = 'ClaudeWatchdogProcStart'
Unregister-Event -SourceIdentifier $sourceId -ErrorAction SilentlyContinue
Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier $sourceId | Out-Null
Invoke-FullScan

try {
    while ($true) {
        $ev = Wait-Event -SourceIdentifier $sourceId -Timeout 60
        if ($null -eq $ev) {
            Invoke-FullScan
        } else {
            try {
                $ne = $ev.SourceEventArgs.NewEvent
                $pidVal = [int]$ne.ProcessID
                $pName = [string]$ne.ProcessName
                if ($pidVal -gt 0) {
                    Invoke-CheckSingleProcess $pidVal $pName
                }
            } catch { }
            Remove-Event -EventIdentifier $ev.EventIdentifier -ErrorAction SilentlyContinue
        }
    }
} finally {
    Unregister-Event -SourceIdentifier $sourceId -ErrorAction SilentlyContinue
    Write-WatchdogLog 'ClaudeIsolation-Watchdog' 'STOPPED'
}