<#
.SYNOPSIS
  Deploys kernel-level outbound locking for Google Chrome Beta, official Claude Desktop (Win32/Squirrel
  and MSIX), Claude Code CLI binaries and IDE-extension claude.exe, so they can ONLY reach TCP 127.0.0.1:<ProxyPort>.

  1. Windows Defender Firewall (fixed group "ClaudeIsolation"): 3 carve-out outbound Block rules per target
     (all non-127.0.0.1 IPv4 + all IPv6; loopback TCP except <ProxyPort>; loopback UDP).
  2. Persistent WFP custom sublayer (weight 0xFFFF, FWPM_FILTER_FLAG_PERSISTENT, no background service):
     Defender's own sublayer (FWPM_SUBLAYER_MPSSVC_WF) carries a max-weight PERMIT for loopback traffic,
     so Defender rules alone CANNOT block 127.0.0.1:<other ports> (e.g. the daily 7897 port). This script
     adds 4 WFP filters per binary: V4 TCP port < ProxyPort, V4 TCP port > ProxyPort, V4 UDP, all V6.

  Discovered targets (all must stay bound after every auto-update; re-run this script or use
  windows_watchdog.ps1):
    - Chrome Beta chrome.exe
    - EVERY *.exe under %LOCALAPPDATA%\AnthropicClaude (Squirrel stub, app-<ver>\claude.exe that actually
      makes the connections, resources\chrome-native-host.exe, claude-ssh-*.exe, github-mcp-server.exe,
      Update.exe ...) except squirrel.exe
    - %USERPROFILE%\.local\bin\claude.exe (native Claude Code CLI)
    - %APPDATA%\Claude\claude-code\<ver>\...\claude.exe (Claude Code bundled/downloaded by Claude Desktop)
    - <UserProfile>\.vscode|.cursor|.windsurf\extensions\anthropic.claude-code-*\resources\native-binary\claude.exe
    - MSIX Claude Desktop by Package SID (Defender rules only)
    - -ExtraExePaths

  Safety: all Defender rules of a run are created first under a unique batch name, WFP filters are
  replaced inside ONE transaction (enumeration/deletion failures abort it), and only then are rules from
  previous runs pruned. On failure the new batch is rolled back and the prior state stays intact.
  Writes a state file (targets, port, counts) for launchers to verify.

  Recommended deployment: copy to C:\Program Files\ClaudeIsolation\ (admin-only writable) and run from there.
  Run in an elevated PowerShell. Use -UserProfile when running as SYSTEM (e.g. from the watchdog task).
#>
[CmdletBinding()]
param(
    [int]$ProxyPort = 17990,
    [string]$UserProfile = $env:USERPROFILE,
    [string]$ChromeBetaExe = "C:\Program Files\Google\Chrome Beta\Application\chrome.exe",
    [string[]]$ExtraExePaths = @(),
    [string]$StateFile = (Join-Path $PSScriptRoot "ClaudeIsolation-state.json"),
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run windows_apply_firewall.ps1 as Administrator."
}
if ($ProxyPort -lt 2 -or $ProxyPort -gt 65534) {
    throw "ProxyPort must be between 2 and 65534."
}

$GroupName = "ClaudeIsolation"

$localAppData = Join-Path $UserProfile "AppData\Local"
$roamingAppData = Join-Path $UserProfile "AppData\Roaming"

# Collect all official Claude Desktop, Claude Code CLI & IDE extension binaries (case-insensitive dedup)
$claudeExes = [System.Collections.Generic.List[string]]::new()
$seenClaudeExes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
function Add-ClaudeExeCandidate([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $full = (Get-Item -LiteralPath $Path).FullName
        if ($seenClaudeExes.Add($full)) {
            $claudeExes.Add($full)
        }
    }
}

$squirrelRoot = Join-Path $localAppData "AnthropicClaude"
if (Test-Path $squirrelRoot) {
    Get-ChildItem -Path $squirrelRoot -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -notin @("squirrel.exe")) {
            Add-ClaudeExeCandidate $_.FullName
        }
    }
}
$cliExe = Join-Path $UserProfile ".local\bin\claude.exe"
Add-ClaudeExeCandidate $cliExe

$desktopCcDir = Join-Path $roamingAppData "Claude\claude-code"
if (Test-Path $desktopCcDir) {
    Get-ChildItem -Path $desktopCcDir -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
        Add-ClaudeExeCandidate $_.FullName
    }
}

foreach ($ideRel in @(".vscode\extensions", ".cursor\extensions", ".windsurf\extensions")) {
    $extRoot = Join-Path $UserProfile $ideRel
    if (Test-Path -LiteralPath $extRoot) {
        Get-ChildItem -LiteralPath $extRoot -Directory -Filter "anthropic.claude-code-*" -ErrorAction SilentlyContinue | ForEach-Object {
            Add-ClaudeExeCandidate (Join-Path $_.FullName "resources\native-binary\claude.exe")
        }
    }
}

foreach ($extra in $ExtraExePaths) { Add-ClaudeExeCandidate $extra }

if (-not $Remove -and $claudeExes.Count -eq 0 -and -not (Test-Path -LiteralPath $ChromeBetaExe)) {
    throw "No Claude / Chrome Beta binaries found; existing firewall rules were NOT modified."
}

# C# Helper: AppContainer SID + Persistent WFP Loopback Carve-Out
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class ClaudeWfpHelper {
    // --- AppContainer SID ---
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out IntPtr ppsid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSid(IntPtr pSid, out IntPtr ptrSid);
    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static string GetAppContainerSid(string pfn) {
        IntPtr sidPtr = IntPtr.Zero, strPtr = IntPtr.Zero;
        try {
            if (DeriveAppContainerSidFromAppContainerName(pfn, out sidPtr) != 0 || sidPtr == IntPtr.Zero) return null;
            if (!ConvertSidToStringSid(sidPtr, out strPtr)) return null;
            return Marshal.PtrToStringUni(strPtr);
        } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
            if (sidPtr != IntPtr.Zero) FreeSid(sidPtr);
        }
    }

    // --- Native WFP Persistent Loopback Sublayer ---
    private static readonly Guid PROVIDER_KEY = new Guid("7b9a4c11-2e5d-4a91-b8f0-179900007899");
    private static readonly Guid SUBLAYER_KEY = new Guid("7b9a4c11-2e5d-4a91-b8f0-179900017899");

    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid FWPM_CONDITION_ALE_APP_ID      = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid FWPM_CONDITION_IP_PROTOCOL     = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT  = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    private const uint RPC_C_AUTHN_WINNT = 10;
    private const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_FILTER_FLAG_PERSISTENT   = 0x00000001;
    private const uint FWP_ACTION_BLOCK = 0x00001001;
    private const uint FWP_EMPTY = 0;
    private const uint FWP_UINT8 = 1;
    private const uint FWP_UINT16 = 2;
    private const uint FWP_UINT32 = 3;
    private const uint FWP_BYTE_BLOB_TYPE = 12;
    private const uint FWP_MATCH_EQUAL = 0;
    private const uint FWP_MATCH_GREATER = 1;
    private const uint FWP_MATCH_LESS = 2;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_IN_USE = 0x8032000A;
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FWPM_DISPLAY_DATA0 {
        public string name;
        public string description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FWPM_PROVIDER0 {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public string serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0 {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_VALUE0 {
        public uint type;
        public ulong value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0 {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0 {
        public uint type;
        public Guid calloutKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0 {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public Guid rawContext;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_ENUM_TEMPLATE0 {
        public IntPtr providerKey;
        public Guid layerKey;
        public int enumType;
        public uint flags;
        public IntPtr providerContextTemplate;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public uint actionMask;
        public IntPtr calloutKey;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, ref FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate, out IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    private static void DeleteAllOurFilters(IntPtr engine) {
        IntPtr provPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Guid)));
        try {
            Marshal.StructureToPtr(PROVIDER_KEY, provPtr, false);
            var layers = new[] { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6 };
            var idsToDelete = new List<ulong>();
            foreach (var layer in layers) {
                var tmpl = new FWPM_FILTER_ENUM_TEMPLATE0 {
                    providerKey = provPtr,
                    layerKey = layer,
                    enumType = 0, // FWP_FILTER_ENUM_FULLY_CONTAINED
                    flags = 0,
                    actionMask = 0xFFFFFFFF
                };
                IntPtr enumHandle;
                uint hr = FwpmFilterCreateEnumHandle0(engine, ref tmpl, out enumHandle);
                if (hr != 0) throw new Exception("FwpmFilterCreateEnumHandle0 failed (layer " + layer + "): 0x" + hr.ToString("X8"));
                try {
                    while (true) {
                        IntPtr entries;
                        uint count;
                        hr = FwpmFilterEnum0(engine, enumHandle, 128, out entries, out count);
                        if (hr != 0) throw new Exception("FwpmFilterEnum0 failed (layer " + layer + "): 0x" + hr.ToString("X8"));
                        if (count == 0) break;
                        try {
                            for (int i = 0; i < count; i++) {
                                IntPtr filterPtr = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                                var f = Marshal.PtrToStructure<FWPM_FILTER0>(filterPtr);
                                idsToDelete.Add(f.filterId);
                            }
                        } finally {
                            FwpmFreeMemory0(ref entries);
                        }
                    }
                } finally {
                    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
                }
            }
            foreach (var id in idsToDelete) {
                uint delHr = FwpmFilterDeleteById0(engine, id);
                if (delHr != 0 && delHr != FWP_E_FILTER_NOT_FOUND) {
                    throw new Exception("FwpmFilterDeleteById0 failed (id=" + id + "): 0x" + delHr.ToString("X8"));
                }
            }
        } finally {
            Marshal.FreeHGlobal(provPtr);
        }
    }

    public static void RemoveLoopbackRules() {
        IntPtr engine;
        uint hr = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
        if (hr != 0) throw new Exception("FwpmEngineOpen0 failed: 0x" + hr.ToString("X8"));
        try {
            hr = FwpmTransactionBegin0(engine, 0);
            if (hr != 0) throw new Exception("FwpmTransactionBegin0 failed: 0x" + hr.ToString("X8"));
            try {
                DeleteAllOurFilters(engine);
                Guid sl = SUBLAYER_KEY;
                hr = FwpmSubLayerDeleteByKey0(engine, ref sl);
                if (hr != 0 && hr != FWP_E_SUBLAYER_NOT_FOUND) throw new Exception("FwpmSubLayerDeleteByKey0 failed: 0x" + hr.ToString("X8"));
                Guid pk = PROVIDER_KEY;
                hr = FwpmProviderDeleteByKey0(engine, ref pk);
                if (hr != 0 && hr != FWP_E_PROVIDER_NOT_FOUND) throw new Exception("FwpmProviderDeleteByKey0 failed: 0x" + hr.ToString("X8"));
                hr = FwpmTransactionCommit0(engine);
                if (hr != 0) throw new Exception("FwpmTransactionCommit0 failed: 0x" + hr.ToString("X8"));
            } catch {
                FwpmTransactionAbort0(engine);
                throw;
            }
        } finally {
            FwpmEngineClose0(engine);
        }
    }

    private static void AddFilter(IntPtr engine, IntPtr provPtr, string name, Guid layer, FWPM_FILTER_CONDITION0[] conds) {
        int condSize = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
        IntPtr condArray = Marshal.AllocHGlobal(condSize * conds.Length);
        try {
            for (int i = 0; i < conds.Length; i++) {
                Marshal.StructureToPtr(conds[i], IntPtr.Add(condArray, i * condSize), false);
            }
            var filter = new FWPM_FILTER0 {
                filterKey = Guid.NewGuid(),
                displayData = new FWPM_DISPLAY_DATA0 { name = name, description = "ClaudeIsolation persistent kernel loopback lock" },
                flags = FWPM_FILTER_FLAG_PERSISTENT,
                providerKey = provPtr,
                layerKey = layer,
                subLayerKey = SUBLAYER_KEY,
                weight = new FWP_VALUE0 { type = FWP_EMPTY, value = 0 },
                numFilterConditions = (uint)conds.Length,
                filterCondition = condArray,
                action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
            };
            ulong id;
            uint hr = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out id);
            if (hr != 0) throw new Exception("FwpmFilterAdd0 failed (" + name + "): 0x" + hr.ToString("X"));
        } finally {
            Marshal.FreeHGlobal(condArray);
        }
    }

    public static int ApplyLoopbackCarveOut(string[] exePaths, ushort allowedPort) {
        IntPtr engine;
        uint hr = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine);
        if (hr != 0) throw new Exception("FwpmEngineOpen0 failed: 0x" + hr.ToString("X"));
        try {
            hr = FwpmTransactionBegin0(engine, 0);
            if (hr != 0) throw new Exception("FwpmTransactionBegin0 failed: 0x" + hr.ToString("X"));
            try {
                DeleteAllOurFilters(engine);

                var provider = new FWPM_PROVIDER0 {
                    providerKey = PROVIDER_KEY,
                    displayData = new FWPM_DISPLAY_DATA0 { name = "ClaudeIsolation WFP Provider", description = "Persistent kernel loopback isolation for Claude" },
                    flags = FWPM_PROVIDER_FLAG_PERSISTENT
                };
                hr = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
                if (hr != 0 && hr != FWP_E_ALREADY_EXISTS) throw new Exception("FwpmProviderAdd0 failed: 0x" + hr.ToString("X"));

                IntPtr provPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Guid)));
                try {
                    Marshal.StructureToPtr(PROVIDER_KEY, provPtr, false);
                    var sublayer = new FWPM_SUBLAYER0 {
                        subLayerKey = SUBLAYER_KEY,
                        displayData = new FWPM_DISPLAY_DATA0 { name = "ClaudeIsolation Loopback Guard", description = "Blocks non-approved loopback TCP/UDP and all IPv6 for Claude apps" },
                        flags = FWPM_SUBLAYER_FLAG_PERSISTENT,
                        providerKey = provPtr,
                        weight = 0xFFFF
                    };
                    hr = FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero);
                    if (hr != 0 && hr != FWP_E_ALREADY_EXISTS) throw new Exception("FwpmSubLayerAdd0 failed: 0x" + hr.ToString("X"));

                    int added = 0;
                    foreach (var path in exePaths) {
                        IntPtr appIdPtr;
                        hr = FwpmGetAppIdFromFileName0(path, out appIdPtr);
                        if (hr != 0) throw new Exception("FwpmGetAppIdFromFileName0 failed (" + path + "): 0x" + hr.ToString("X"));
                        try {
                            string leaf = System.IO.Path.GetFileName(path);

                            // 1a. Block 127.0.0.1 TCP port < allowedPort
                            AddFilter(engine, provPtr,
                                "[ClaudeIsolation-" + allowedPort + "] WFP " + leaf + " Block Loopback TCP <" + allowedPort,
                                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                new[] {
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appIdPtr.ToInt64() } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT32, value = 0x7F000001UL } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_PROTOCOL, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT8, value = 6UL } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_REMOTE_PORT, matchType = FWP_MATCH_LESS, conditionValue = new FWP_VALUE0 { type = FWP_UINT16, value = (ulong)allowedPort } }
                                });
                            added++;

                            // 1b. Block 127.0.0.1 TCP port > allowedPort
                            AddFilter(engine, provPtr,
                                "[ClaudeIsolation-" + allowedPort + "] WFP " + leaf + " Block Loopback TCP >" + allowedPort,
                                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                new[] {
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appIdPtr.ToInt64() } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT32, value = 0x7F000001UL } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_PROTOCOL, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT8, value = 6UL } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_REMOTE_PORT, matchType = FWP_MATCH_GREATER, conditionValue = new FWP_VALUE0 { type = FWP_UINT16, value = (ulong)allowedPort } }
                                });
                            added++;

                            // 2. Block 127.0.0.1 UDP (all ports)
                            AddFilter(engine, provPtr,
                                "[ClaudeIsolation-" + allowedPort + "] WFP " + leaf + " Block Loopback UDP",
                                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                new[] {
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appIdPtr.ToInt64() } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT32, value = 0x7F000001UL } },
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_IP_PROTOCOL, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT8, value = 17UL } }
                                });
                            added++;

                            // 3. Block ALL IPv6 outbound (including ::1 loopback)
                            AddFilter(engine, provPtr,
                                "[ClaudeIsolation-" + allowedPort + "] WFP " + leaf + " Block All IPv6",
                                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                new[] {
                                    new FWPM_FILTER_CONDITION0 { fieldKey = FWPM_CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appIdPtr.ToInt64() } }
                                });
                            added++;
                        } finally {
                            FwpmFreeMemory0(ref appIdPtr);
                        }
                    }
                    hr = FwpmTransactionCommit0(engine);
                    if (hr != 0) throw new Exception("FwpmTransactionCommit0 failed: 0x" + hr.ToString("X8"));
                    return added;
                } finally {
                    Marshal.FreeHGlobal(provPtr);
                }
            } catch {
                FwpmTransactionAbort0(engine);
                throw;
            }
        } finally {
            FwpmEngineClose0(engine);
        }
    }
}
"@ -ErrorAction Stop | Out-Null

if ($Remove) {
    $allOld = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        $_.Group -eq $GroupName -or $_.Group -like "ClaudeIsolation-*"
    }
    if ($allOld) { $allOld | Remove-NetFirewallRule }
    [ClaudeWfpHelper]::RemoveLoopbackRules()
    Write-Output "[OK] Removed all Defender ($GroupName / ClaudeIsolation-*) and WFP loopback isolation rules."
    exit 0
}

# Zero-gap atomic replacement: create all new rules directly in canonical group "ClaudeIsolation"
# with a unique batch -Name prefix first, commit WFP atomically, then prune rules from prior batches/groups.
$runId = [guid]::NewGuid().ToString("N").Substring(0, 8)
$batchPrefix = "ClaudeIsolation-$runId-"
$script:ruleSeq = 0

function Add-DefenderCarveOut {
    param([string]$Label, [string]$ProgramPath = "", [string]$PackageSid = "")
    $lowEnd = $ProxyPort - 1
    $highStart = $ProxyPort + 1
    $blockedTcpPorts = @("1-$lowEnd", "$highStart-65535")

    $baseCommon = @{
        Direction = "Outbound"
        Action    = "Block"
        Profile   = "Any"
        Enabled   = "True"
        Group     = $GroupName
    }
    if ($PackageSid) { $baseCommon["Package"] = $PackageSid }
    elseif ($ProgramPath) { $baseCommon["Program"] = $ProgramPath }
    else { throw "Specify ProgramPath or PackageSid" }

    $script:ruleSeq++
    New-NetFirewallRule @baseCommon -Name ($batchPrefix + $script:ruleSeq) -DisplayName "[$GroupName] $Label - Block Non-Loopback IPv4 & All IPv6" -RemoteAddress @("0.0.0.0-127.0.0.0", "127.0.0.2-255.255.255.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") | Out-Null

    $script:ruleSeq++
    New-NetFirewallRule @baseCommon -Name ($batchPrefix + $script:ruleSeq) -DisplayName "[$GroupName] $Label - Block Loopback TCP Except $ProxyPort" -Protocol TCP -RemoteAddress "127.0.0.1" -RemotePort $blockedTcpPorts | Out-Null

    $script:ruleSeq++
    New-NetFirewallRule @baseCommon -Name ($batchPrefix + $script:ruleSeq) -DisplayName "[$GroupName] $Label - Block Loopback UDP" -Protocol UDP -RemoteAddress "127.0.0.1" | Out-Null
}

$wfpTargetExes = [System.Collections.Generic.List[string]]::new()

try {
    # 1. Google Chrome Beta
    if (Test-Path -LiteralPath $ChromeBetaExe) {
        Add-DefenderCarveOut -Label "ChromeBeta" -ProgramPath $ChromeBetaExe
        $wfpTargetExes.Add($ChromeBetaExe)
        Write-Output "[OK] Staged Defender carve-out for ChromeBeta"
    }

    # 2. Official Claude Desktop & Claude Code CLI Win32 binaries
    $idx = 0
    foreach ($exePath in $claudeExes) {
        $idx++
        $leaf = [System.IO.Path]::GetFileNameWithoutExtension($exePath)
        $parent = Split-Path -Leaf (Split-Path -Parent $exePath)
        Add-DefenderCarveOut -Label "Claude-$parent-$leaf" -ProgramPath $exePath
        $wfpTargetExes.Add($exePath)
    }
    Write-Output "[OK] Staged Defender carve-out for $idx Claude Desktop / CLI binaries"

    # 3. Also bind MSIX Package SID (AnthropicPBC.Claude)
    $msix = Get-AppxPackage -Name "AnthropicPBC.Claude" -ErrorAction SilentlyContinue | Select-Object -First 1
    $pfn = if ($msix) { $msix.PackageFamilyName } else { "AnthropicPBC.Claude_fnn82j28hfe8t" }
    $sid = [ClaudeWfpHelper]::GetAppContainerSid($pfn)
    if ($sid) {
        Add-DefenderCarveOut -Label "ClaudeDesktop-MSIX" -PackageSid $sid
        Write-Output "[OK] Staged Defender carve-out for MSIX Package SID ($pfn -> $sid)"
    }

    # 4. Atomic WFP persistent kernel loopback & IPv6 update
    $wfpCount = [ClaudeWfpHelper]::ApplyLoopbackCarveOut($wfpTargetExes.ToArray(), [uint16]$ProxyPort)
    Write-Output "[OK] Committed $wfpCount persistent WFP kernel loopback/IPv6 filters (sublayer weight=0xFFFF) for $($wfpTargetExes.Count) binaries"

    # 5. Prune old rules from previous batches and any legacy ClaudeIsolation-* groups
    $oldRules = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        ($_.Group -eq $GroupName -or $_.Group -like "ClaudeIsolation-*") -and ($_.Name -notlike "$batchPrefix*")
    }
    if ($oldRules) { $oldRules | Remove-NetFirewallRule }

    Write-Output "[OK] Activated $($script:ruleSeq) Defender rules in canonical group '$GroupName' (batch $runId, port $ProxyPort)."

    # 6. Write state file
    $stateObj = [ordered]@{
        port              = $ProxyPort
        generatedAt       = (Get-Date).ToString("o")
        targets           = @($wfpTargetExes.ToArray())
        msixSid           = $(if ($sid) { $sid } else { "" })
        defenderRuleCount = $script:ruleSeq
        wfpFilterCount    = $wfpCount
    }
    [System.IO.File]::WriteAllText($StateFile, ($stateObj | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
    Write-Output "[OK] Wrote state file: $StateFile"
} catch {
    Write-Warning "Rule staging failed; rolling back batch $runId and keeping prior firewall state intact."
    Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$batchPrefix*" } | Remove-NetFirewallRule
    throw
}
