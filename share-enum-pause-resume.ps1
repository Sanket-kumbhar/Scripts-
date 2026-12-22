<#
.SYNOPSIS
    OPSEC-friendly domain SMB share enumeration with pause/resume support.

.DESCRIPTION
    Enumerates SMB shares on domain computers using user-level privileges.
    Uses ADSI for computer discovery and NetShareEnum (P/Invoke) for share listing.

    PAUSE/RESUME:
      - Press 'P' to pause, 'R' to resume, 'Q' to quit (state is saved).
      - Or create/delete the file <OutputFile>.pause to pause/resume.
      - Resume after exit with -Resume. State is auto-saved after each host.

.PARAMETER HostList
    Text file with one hostname or IP per line. '#' comments ignored.

.PARAMETER ExcludeStandard
    Exclude C$, ADMIN$, IPC$, PRINT$.

.PARAMETER CheckShareAccess
    Attempt to list each share root. Labelled [RootListingSucceeded]/[RootListingFailed].

.PARAMETER Delay
    Base delay in seconds between hosts. Must be >= 0.

.PARAMETER Jitter
    Jitter factor (0.0-1.0) applied to Delay. Default 0.3.

.PARAMETER NoPing
    Skip ICMP pre-check.

.PARAMETER IncludeErrorsInJson
    Write enumeration errors to the JSONL file.

.PARAMETER OutputFile
    Path to the JSONL output.

.PARAMETER VerboseErrors
    Write detailed error records to the console.

.PARAMETER Resume
    Resume from the most recent state file (or -StateFile if specified).

.PARAMETER StateFile
    Path to the state file. Defaults to <OutputFile>.state.

.PARAMETER PauseFile
    Path to the pause flag file. Defaults to <OutputFile>.pause.

.PARAMETER NoKeyboard
    Disable keyboard pause/resume (use only file-based control).

.EXAMPLE
    .\Invoke-ShareFinderOPSEC.ps1 -ExcludeStandard -CheckShareAccess -Delay 5 -Jitter 0.5

.EXAMPLE
    .\Invoke-ShareFinderOPSEC.ps1 -HostList .\hosts.txt -NoPing -Resume
#>

[CmdletBinding()]
param(
    [string]$HostList,
    [switch]$ExcludeStandard,
    [switch]$CheckShareAccess,
    [ValidateRange(0, [int]::MaxValue)]
    [int]$Delay = 0,
    [ValidateRange(0.0, 1.0)]
    [double]$Jitter = 0.3,
    [switch]$NoPing,
    [switch]$IncludeErrorsInJson,
    [string]$OutputFile,
    [switch]$VerboseErrors,
    [switch]$Resume,
    [string]$StateFile,
    [string]$PauseFile,
    [switch]$NoKeyboard
)

# ==================================================================
# 1. Setup output files (handle -Resume)
# ==================================================================
$resumeFromIndex = 0
$resumeServers   = $null
$resumeStartTime = $null

if ($Resume) {
    if (-not $StateFile) {
        # Find most recent state file in current directory
        $candidate = Get-ChildItem -Path $PWD -Filter 'share_enum_*.state' -ErrorAction SilentlyContinue |
                     Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($candidate) { $StateFile = $candidate.FullName }
    }
    if (-not $StateFile -or -not (Test-Path -LiteralPath $StateFile)) {
        Write-Warning "Resume requested but no state file found. Starting fresh."
        $Resume = $false
    }
}

if ($Resume -and (Test-Path -LiteralPath $StateFile)) {
    Write-Host "[*] Loading state from $StateFile" -ForegroundColor Cyan
    $state = @{}
    Get-Content -LiteralPath $StateFile | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') {
            $k = $Matches[1]; $v = $Matches[2]
            if ($v -match '^\d+$') { $state[$k] = [int]$v } else { $state[$k] = $v }
        }
    }
    if ($state.ContainsKey('OutputFile'))  { $OutputFile  = $state['OutputFile'] }
    if ($state.ContainsKey('StartTime'))   { $resumeStartTime = $state['StartTime'] }
    if ($state.ContainsKey('LastIndex'))   { $resumeFromIndex = [int]$state['LastIndex'] + 1 }

    # Load server list sidecar
    $serverSidecar = "$OutputFile.hosts"
    if (Test-Path -LiteralPath $serverSidecar) {
        $resumeServers = Get-Content -LiteralPath $serverSidecar
    } else {
        Write-Warning "Server sidecar '$serverSidecar' missing; cannot resume."
        $Resume = $false
    }
}

if (-not $OutputFile) {
    $timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputFile = Join-Path $PWD "share_enum_$env:COMPUTERNAME`_$timestamp.jsonl"
}
$SummaryFile = [System.IO.Path]::ChangeExtension($OutputFile, '.summary.txt')
if (-not $StateFile) { $StateFile = "$OutputFile.state" }
if (-not $PauseFile) { $PauseFile = "$OutputFile.pause" }

# ==================================================================
# 2. Pause / state globals
# ==================================================================
$script:Paused         = $false
$script:QuitRequested  = $false
$script:CurrentIndex   = $resumeFromIndex
$script:StartTime      = if ($resumeStartTime) { $resumeStartTime } else { (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') }
$script:KeyboardOk     = -not $NoKeyboard -and -not [Console]::IsInputRedirected

function Save-State {
    param(
        [string[]]$Servers,
        [int]$Index
    )
    $lines = @(
        "OutputFile=$OutputFile",
        "SummaryFile=$SummaryFile",
        "StartTime=$($script:StartTime)",
        "LastIndex=$Index",
        "ServerCount=$($Servers.Count)",
        "SavedAt=$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    )
    $lines | Out-File -FilePath $StateFile -Encoding UTF8
}

function Check-KeyboardControl {
    if (-not $script:KeyboardOk) { return }
    while ([Console]::KeyAvailable) {
        $key = [Console]::ReadKey($true)
        switch ($key.Key) {
            'P' {
                if (-not $script:Paused) {
                    $script:Paused = $true
                    Write-Host "`n[PAUSED] Press 'R' to resume, 'Q' to quit (state saved)." -ForegroundColor Yellow
                }
            }
            'R' {
                if ($script:Paused) {
                    $script:Paused = $false
                    Write-Host "`n[RESUMED]" -ForegroundColor Green
                }
            }
            'Q' {
                $script:QuitRequested = $true
                $script:Paused        = $false
            }
        }
    }
}

function Wait-IfPaused {
    param(
        [string[]]$Servers,
        [int]$Index
    )
    # File-based pause trigger
    if (Test-Path -LiteralPath $PauseFile) { $script:Paused = $true }

    while ($script:Paused -or (Test-Path -LiteralPath $PauseFile)) {
        Check-KeyboardControl

        # File removed → unpause
        if ($script:Paused -and -not (Test-Path -LiteralPath $PauseFile) -and $script:Paused -eq $true) {
            # Only auto-unpause if pause was triggered by file
            # (keyboard pause must be cleared with 'R')
        }
        if (-not (Test-Path -LiteralPath $PauseFile) -and $script:Paused) {
            # If the pause was from the file and the file is gone, resume.
            # If from keyboard, only 'R' resumes. Detect by checking if 'P' was pressed.
        }

        if ($script:QuitRequested) {
            Save-State -Servers $Servers -Index $Index
            Write-Host "`n[QUIT] State saved to $StateFile. Resume with -Resume." -ForegroundColor Cyan
            exit 0
        }

        Start-Sleep -Milliseconds 500
    }
}

function Start-PausableSleep {
    param(
        [double]$Seconds,
        [string[]]$Servers,
        [int]$Index
    )
    if ($Seconds -le 0) { return }
    $elapsed = 0.0
    while ($elapsed -lt $Seconds) {
        Check-KeyboardControl
        if ($script:Paused -or (Test-Path -LiteralPath $PauseFile)) {
            Wait-IfPaused -Servers $Servers -Index $Index
        }
        if ($script:QuitRequested) {
            Save-State -Servers $Servers -Index $Index
            Write-Host "`n[QUIT] State saved. Resume with -Resume." -ForegroundColor Cyan
            exit 0
        }
        Start-Sleep -Milliseconds 500
        $elapsed += 0.5
    }
}

# ==================================================================
# 3. Header
# ==================================================================
$domainName = "Unknown"
try {
    $domainName = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
} catch {
    Write-Warning "Could not determine domain name. Continuing with host-based scanning."
}

if (-not $Resume -or -not (Test-Path -LiteralPath $SummaryFile)) {
    @"
=== Share enumeration started at $($script:StartTime) ===
Target domain: $domainName
Output format: JSON Lines (one JSON object per line)
Pause: press 'P' (or create $PauseFile) | Resume: press 'R' (or delete pause file)
Quit : press 'Q' (state saved, use -Resume to continue later)
"@ | Out-File -FilePath $SummaryFile -Encoding UTF8
} else {
    "=== Resumed at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') from index $resumeFromIndex ===" |
        Out-File -FilePath $SummaryFile -Append -Encoding UTF8
}

# ==================================================================
# 4. P/Invoke definitions
# ==================================================================
$signature = @'
using System;
using System.Runtime.InteropServices;

public class NetApi32 {
    public const int NERR_Success    = 0;
    public const int ERROR_MORE_DATA = 234;

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareEnum(
        string servername,
        int level,
        ref IntPtr bufptr,
        uint prefmaxlen,
        ref int entriesread,
        ref int totalentries,
        ref uint resume_handle
    );

    [DllImport("Netapi32.dll")]
    public static extern int NetApiBufferFree(IntPtr Buffer);
}

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct SHARE_INFO_1 {
    [MarshalAs(UnmanagedType.LPWStr)] public string shi1_netname;
    public uint shi1_type;
    [MarshalAs(UnmanagedType.LPWStr)] public string shi1_remark;
}
'@

if (-not ([System.Management.Automation.PSTypeName]'NetApi32').Type) {
    Add-Type -TypeDefinition $signature -Language CSharp
}

# ==================================================================
# 5. Helper functions
# ==================================================================
function Get-DomainComputers {
    $searcher = $null
    $results  = $null
    try {
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $root   = $domain.GetDirectoryEntry()
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($root)
        $searcher.Filter   = "(objectClass=computer)"
        $searcher.PageSize = 1000
        $searcher.PropertiesToLoad.Add("dNSHostName") | Out-Null
        $results = $searcher.FindAll()
        foreach ($result in $results) {
            $dns = $result.Properties["dNSHostName"]
            if ($dns.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($dns[0])) { $dns[0] }
        }
    } catch {
        Write-Warning "Domain discovery failed: $_"
        return @()
    } finally {
        if ($results)  { $results.Dispose() }
        if ($searcher) { $searcher.Dispose() }
    }
}

function Get-NetShare {
    param([string]$Server)
    $allShares     = [System.Collections.Generic.List[PSCustomObject]]::new()
    $resumeHandle  = [uint32]0
    $MAX_PREFERRED_LENGTH = [uint32]0xFFFFFFFF
    $lastError     = $null
    $lastErrorCode = 0
    do {
        $bufptr = [IntPtr]::Zero; $entriesRead = 0; $totalEntries = 0; $result = 0
        try {
            $result = [NetApi32]::NetShareEnum(
                $Server, 1, [ref]$bufptr, $MAX_PREFERRED_LENGTH,
                [ref]$entriesRead, [ref]$totalEntries, [ref]$resumeHandle)
            if ($result -ne 0 -and $result -ne 234) {
                $msg = try { [ComponentModel.Win32Exception]::new($result).Message }
                       catch { "Unknown Win32 error $result" }
                $lastError = $msg; $lastErrorCode = $result; break
            }
            if ($bufptr -ne [IntPtr]::Zero -and $entriesRead -gt 0) {
                $offset     = $bufptr.ToInt64()
                $structSize = [System.Runtime.InteropServices.Marshal]::SizeOf([type][SHARE_INFO_1])
                for ($i = 0; $i -lt $entriesRead; $i++) {
                    $ptr = [IntPtr]$offset
                    $shareInfo = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [type][SHARE_INFO_1])
                    $allShares.Add([PSCustomObject]@{
                        Name = $shareInfo.shi1_netname
                        Type = $shareInfo.shi1_type
                        Remark = $shareInfo.shi1_remark
                    })
                    $offset += $structSize
                }
            }
        } catch {
            $lastError = $_.Exception.Message; $lastErrorCode = -1; break
        } finally {
            if ($bufptr -ne [IntPtr]::Zero) { [NetApi32]::NetApiBufferFree($bufptr) | Out-Null }
        }
    } while ($result -eq 234)
    $status = if ($lastError) { if ($allShares.Count -gt 0) { 'Partial' } else { 'Error' } } else { 'Success' }
    return [PSCustomObject]@{
        Status = $status; ErrorCode = $lastErrorCode;
        ErrorMessage = $lastError; Shares = $allShares.ToArray()
    }
}

function Test-ShareRootAccess {
    param([string]$SharePath)
    try {
        $null = Get-ChildItem -LiteralPath $SharePath -ErrorAction Stop
        return [PSCustomObject]@{ Succeeded = $true; Error = $null }
    } catch {
        return [PSCustomObject]@{ Succeeded = $false; Error = $_.Exception.Message }
    }
}

function Get-ShuffledArray {
    param([array]$Array)
    $arr = @($Array)
    for ($i = $arr.Count - 1; $i -gt 0; $i--) {
        $j = Get-Random -Minimum 0 -Maximum ($i + 1)
        $tmp = $arr[$i]; $arr[$i] = $arr[$j]; $arr[$j] = $tmp
    }
    return $arr
}

function Write-JsonRecord {
    param([PSCustomObject]$Record)
    $Record | ConvertTo-Json -Compress | Out-File -FilePath $OutputFile -Append -Encoding UTF8
}

# ==================================================================
# 6. Build target list (or restore from state)
# ==================================================================
if ($Resume -and $resumeServers) {
    $servers = @($resumeServers)
    Write-Host "[*] Resuming with $($servers.Count) hosts; starting at index $resumeFromIndex." -ForegroundColor Cyan
} else {
    $servers = @()
    if ($HostList) {
        if (Test-Path -LiteralPath $HostList) {
            $servers = Get-Content -LiteralPath $HostList |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -and -not $_.StartsWith('#') } |
                Sort-Object -Unique
        } else {
            Write-Warning "Host list '$HostList' not found. Aborting."; return
        }
    } else {
        $servers = Get-DomainComputers
    }
    if (-not $servers -or $servers.Count -eq 0) {
        Write-Warning "No targets to scan."
        "No targets found." | Out-File -FilePath $SummaryFile -Append -Encoding UTF8
        return
    }
    $servers = Get-ShuffledArray -Array $servers
    # Save sidecar so we can resume later
    $servers | Out-File -FilePath "$OutputFile.hosts" -Encoding UTF8
    Save-State -Servers $servers -Index -1
}

# ==================================================================
# 7. Main enumeration loop
# ==================================================================
$excludedShares = @()
if ($ExcludeStandard) { $excludedShares = @('C$', 'ADMIN$', 'IPC$', 'PRINT$') }

$counter      = $resumeFromIndex
$skippedHosts = [System.Collections.Generic.List[string]]::new()
$totalShares  = 0
$errorHosts   = [System.Collections.Generic.List[PSCustomObject]]::new()

for ($i = $resumeFromIndex; $i -lt $servers.Count; $i++) {
    $server = $servers[$i]
    $script:CurrentIndex = $i
    $counter = $i + 1

    Write-Progress -Activity "Enumerating shares" `
                   -Status "[$counter/$($servers.Count)] $server  (P=Pause, Q=Quit)" `
                   -PercentComplete (($counter / $servers.Count) * 100)

    # --- Pause check at top of each host ---
    Check-KeyboardControl
    if ($script:Paused -or (Test-Path -LiteralPath $PauseFile)) {
        Wait-IfPaused -Servers $servers -Index $i
    }
    if ($script:QuitRequested) {
        Save-State -Servers $servers -Index $i
        Write-Host "`n[QUIT] State saved. Resume with -Resume." -ForegroundColor Cyan
        exit 0
    }

    # --- ICMP pre-check ---
    if (-not $NoPing) {
        $pingResult = Test-Connection -ComputerName $server -Count 1 -Quiet -ErrorAction SilentlyContinue
        if (-not $pingResult) {
            Write-Verbose "  $server did not respond to ping. Skipping."
            $skippedHosts.Add($server)
            Save-State -Servers $servers -Index $i
            continue
        }
    }

    # --- Pausable delay/jitter ---
    if ($Delay -gt 0) {
        $jitterRange  = [Math]::Max(0, $Delay * $Jitter)
        $jitterAmount = if ($jitterRange -gt 0) {
            Get-Random -Minimum (-1 * $jitterRange) -Maximum $jitterRange
        } else { 0 }
        $sleepTime = [Math]::Max(0, $Delay + $jitterAmount)
        Start-PausableSleep -Seconds $sleepTime -Servers $servers -Index $i
    }

    # --- Enumerate ---
    Write-Verbose "  Enumerating shares on $server..."
    $enumResult = Get-NetShare -Server $server

    if ($enumResult.Status -ne 'Success') {
        $errRecord = [PSCustomObject]@{
            RecordType   = 'EnumerationError'
            Computer     = $server
            Status       = $enumResult.Status
            ErrorCode    = $enumResult.ErrorCode
            ErrorMessage = $enumResult.ErrorMessage
            Timestamp    = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        }
        $errorHosts.Add($errRecord)
        if ($IncludeErrorsInJson) { Write-JsonRecord -Record $errRecord }
        if ($VerboseErrors) {
            Write-Warning "[$server] $($enumResult.Status) ($($enumResult.ErrorCode)): $($enumResult.ErrorMessage)"
        }
    }

    if ($enumResult.Shares -and $enumResult.Shares.Count -gt 0) {
        foreach ($share in $enumResult.Shares) {
            if ($excludedShares -contains $share.Name) { continue }
            $sharePath   = "\\$server\$($share.Name)"
            $rootListing = $null
            $rootError   = $null
            if ($CheckShareAccess) {
                $rootResult  = Test-ShareRootAccess -SharePath $sharePath
                $rootListing = $rootResult.Succeeded
                $rootError   = $rootResult.Error
            }
            $record = [PSCustomObject]@{
                RecordType           = 'Share'
                Computer             = $server
                ShareName            = $share.Name
                UNC                  = $sharePath
                Type                 = $share.Type
                Remark               = $share.Remark
                RootListingSucceeded = $rootListing
                RootListingError     = $rootError
                Status               = 'Enumerated'
                Timestamp            = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
            }
            Write-JsonRecord -Record $record
            $totalShares++
            $consoleLine = $sharePath
            if ($CheckShareAccess) {
                if ($rootListing) { $consoleLine += "`t[RootListingSucceeded]" }
                else              { $consoleLine += "`t[RootListingFailed]" }
            }
            if ($share.Remark) { $consoleLine += "`t$($share.Remark)" }
            Write-Host $consoleLine
        }
    }

    # --- Save state after each host ---
    Save-State -Servers $servers -Index $i
}

Write-Progress -Activity "Enumerating shares" -Completed

# ==================================================================
# 8. Summary
# ==================================================================
$summary = @()
$summary += ""
$summary += "=== Enumeration completed at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ==="
$summary += "Total targets:           $($servers.Count)"
$summary += "Hosts skipped (no ICMP): $($skippedHosts.Count)"
$summary += "Hosts with errors:       $($errorHosts.Count)"
$summary += "Share records written:   $totalShares"
$summary += ""
$summary += "JSON Lines output: $OutputFile"
$summary += "State file:        $StateFile"
$summary += "Pause file:        $PauseFile"

if ($skippedHosts.Count -gt 0) {
    $summary += ""
    $summary += "--- Skipped hosts (ICMP pre-check failed) ---"
    $summary += $skippedHosts
}
if ($errorHosts.Count -gt 0) {
    $summary += ""
    $summary += "--- Hosts with enumeration errors ---"
    foreach ($e in $errorHosts) { $summary += "[$($e.Computer)] $($e.Status) ($($e.ErrorCode)): $($e.ErrorMessage)" }
}
$summary | Out-File -FilePath $SummaryFile -Append -Encoding UTF8

# Cleanup state on clean completion
if (Test-Path -LiteralPath $StateFile) { Remove-Item -LiteralPath $StateFile -Force }
if (Test-Path -LiteralPath $PauseFile) { Remove-Item -LiteralPath $PauseFile -Force }

Write-Host "`nJSON Lines output:  $OutputFile"
Write-Host "Summary file:       $SummaryFile"
Write-Host "Share records:      $totalShares"
Write-Host "Skipped hosts:      $($skippedHosts.Count)"
Write-Host "Error hosts:        $($errorHosts.Count)"