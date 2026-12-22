<#
.SYNOPSIS
    OPSEC-friendly BloodHound collector for the Users module.
    Loads AD module from a custom path (no admin/install required).
    Fixes HasSIDHistory TypedPrincipal schema for BloodHound CE v6.
#>

[CmdletBinding()]
param(
    [string]$RSATPath = "$env:USERPROFILE\Downloads\ActiveDirectory",
    [string]$Domain,
    [string]$Server,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputPath = (Get-Location).Path,
    [int]$Throttle = 250,
    [int]$Jitter = 40,
    [switch]$CollectACL
)

# ---------- Load Custom RSAT Module ----------
if (Test-Path $RSATPath) {
    Write-Host "[*] Loading Active Directory module from $RSATPath" -ForegroundColor Cyan
    $moduleManifest = Join-Path $RSATPath "ActiveDirectory.psd1"
    $moduleDll      = Join-Path $RSATPath "Microsoft.ActiveDirectory.Management.dll"

    if (Test-Path $moduleManifest) {
        Import-Module $moduleManifest -Force -ErrorAction Stop
    } elseif (Test-Path $moduleDll) {
        Import-Module $moduleDll -Force -ErrorAction Stop
    } else {
        Write-Error "Could not find ActiveDirectory.psd1 or Microsoft.ActiveDirectory.Management.dll in $RSATPath"
        exit 1
    }
} else {
    Write-Error "RSAT path not found: $RSATPath"
    exit 1
}

if (-not (Get-Command Get-ADObject -ErrorAction SilentlyContinue)) {
    Write-Error "Get-ADObject is still not available. Check your RSAT path and ensure you are running powershell.exe (v5.1), not pwsh.exe."
    exit 1
}

# ---------- OPSEC helpers ----------
function Start-OpsecDelay {
    param([int]$BaseMs, [int]$JitterPct)
    $jitterMs = [math]::Round($BaseMs * ($JitterPct / 100.0))
    $delay = Get-Random -Minimum ($BaseMs - $jitterMs) -Maximum ($BaseMs + $jitterMs)
    if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
}

# ---------- AD connection (ADWS) ----------
$adParams = @{}
if ($Domain)     { $adParams['Server']     = if ($Server) { $Server } else { $Domain } }
elseif ($Server) { $adParams['Server']     = $Server }
if ($Credential) { $adParams['Credential'] = $Credential }

# ---------- BloodHound ACE parser (optional) ----------
function ConvertTo-BHAce {
    param(
        [System.Security.AccessControl.AuthorizationRule]$Rule,
        [string]$ObjectTypeGuid = $null
    )
    $ace = @{
        PrincipalSID  = $Rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        PrincipalType = if ($Rule.IdentityReference -is [System.Security.Principal.NTAccount]) { 'User' } else { 'Group' }
        Right         = $Rule.ActiveDirectoryRights.ToString()
        AccessMask    = [int]$Rule.ActiveDirectoryRights
        ObjectType    = $ObjectTypeGuid
        IsInherited   = $Rule.IsInherited
        InheritanceFlags = $Rule.InheritanceFlags.ToString()
    }
    return $ace
}

function Get-BHAcesFromSD {
    param([byte[]]$SecurityDescriptorBytes)
    $aces = @()
    if (-not $SecurityDescriptorBytes) { return $aces }
    try {
        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $SecurityDescriptorBytes, 0
        $dacl = $sd.DiscretionaryAcl
        if ($null -eq $dacl) { return $aces }
        foreach ($ace in $dacl) {
            if ($ace -is [System.Security.AccessControl.ObjectAccessRule] -or
                $ace -is [System.Security.AccessControl.AccessRule]) {
                $guid = $null
                if ($ace -is [System.Security.AccessControl.ObjectAccessRule]) {
                    $guid = $ace.ObjectType.ToString()
                }
                $aces += ConvertTo-BHAce -Rule $ace -ObjectTypeGuid $guid
            }
        }
    } catch {
        Write-Verbose "Failed to parse SD: $_"
    }
    return $aces
}

# ---------- BloodHound user builder ----------
function Get-BHUserObject {
    param(
        [Microsoft.ActiveDirectory.Management.ADObject]$ADUser,
        [switch]$WithACL
    )

    $sid  = $ADUser.objectSid.Value
    $name = $ADUser.sAMAccountName
    $dn   = $ADUser.DistinguishedName
    $dom  = $ADUser.domainname
    $domSid = ($ADUser.objectSid.Value -replace '-\d+$')

    $props = @{
        name                  = $name
        domain                = $dom
        domainsid             = $domSid
        distinguishedname     = $dn
        enabled               = -not (($ADUser.userAccountControl -band 0x2) -eq 0x2)
        lastlogon             = if ($ADUser.lastLogonTimestamp) { [int64](($ADUser.lastLogonTimestamp - (Get-Date '1601-01-01')).TotalSeconds) } else { 0 }
        pwdlastset            = if ($ADUser.pwdLastSet) { [int64](($ADUser.pwdLastSet - (Get-Date '1601-01-01')).TotalSeconds) } else { 0 }
        serviceprincipalnames = @($ADUser.servicePrincipalName)
        hasspn                = ($ADUser.servicePrincipalName.Count -gt 0)
        displayname           = $ADUser.displayName
        email                 = $ADUser.mail
        title                 = $ADUser.title
        description           = $ADUser.description
        admincount            = ($ADUser.adminCount -eq $true)
        whencreated           = if ($ADUser.whenCreated) { [int64](($ADUser.whenCreated - (Get-Date '1601-01-01')).TotalSeconds) } else { 0 }
    }

    $delegateTo = @()
    if ($ADUser.'msDS-AllowedToDelegateTo') {
        $delegateTo = @($ADUser.'msDS-AllowedToDelegateTo')
    }

    # FIXED: HasSIDHistory must be an array of TypedPrincipal objects
    $sidHistory = @()
    if ($ADUser.sIDHistory) {
        $sidHistory = @($ADUser.sIDHistory | ForEach-Object {
            @{
                ObjectIdentifier = $_.Value
                ObjectType       = 'User'   # Default; adjust to Group/Computer if known
            }
        })
    }

    $aces = @()
    if ($WithACL -and $ADUser.nTSecurityDescriptor) {
        $aces = Get-BHAcesFromSD -SecurityDescriptorBytes $ADUser.nTSecurityDescriptor
    }

    $bhUser = @{
        ObjectIdentifier  = $sid
        PrimaryGroupSID   = if ($ADUser.primaryGroupID) { "$domSid-$($ADUser.primaryGroupID)" } else { $null }
        Properties        = $props
        AllowedToDelegate = $delegateTo
        Aces              = $aces
        SPNTargets        = @()
        HasSIDHistory     = $sidHistory
        IsDeleted         = $false
    }

    return $bhUser
}

# ---------- Main collection ----------
Write-Host "[*] Collecting users via ADWS (DC-only)..." -ForegroundColor Cyan

$adProps = @(
    'objectSid','sAMAccountName','userAccountControl','servicePrincipalName',
    'lastLogonTimestamp','pwdLastSet','distinguishedName','primaryGroupID',
    'displayName','mail','title','description','adminCount','whenCreated',
    'sIDHistory','msDS-AllowedToDelegateTo','domainname'
)
if ($CollectACL) { $adProps += 'nTSecurityDescriptor' }

try {
    $users = Get-ADObject @adParams -LDAPFilter '(objectCategory=user)' -Properties $adProps -ResultPageSize 1000
} catch {
    Write-Error "Failed to query AD: $_"
    exit 1
}

$bhUsers = New-Object System.Collections.Generic.List[object]
$count = 0
foreach ($u in $users) {
    if ($u.objectClass -contains 'computer') { continue }

    $bhUser = Get-BHUserObject -ADUser $u -WithACL:$CollectACL
    $bhUsers.Add($bhUser)
    $count++

    if ($count % 100 -eq 0) { Write-Host "    ... $count users processed" -ForegroundColor DarkGray }
    Start-OpsecDelay -BaseMs $Throttle -JitterPct $Jitter
}

$methodsBitmask = if ($CollectACL) { 97 } else { 33 }

$output = @{
    data = $bhUsers.ToArray()
    meta = @{
        type    = 'users'
        count   = $bhUsers.Count
        version = 6
        methods = $methodsBitmask
    }
}

$outFile = Join-Path $OutputPath "users.json"
$output | ConvertTo-Json -Depth 10 -Compress | Set-Content -Path $outFile -Encoding UTF8

Write-Host "[+] Wrote $($bhUsers.Count) users to $outFile" -ForegroundColor Green
Write-Host "[*] Ingest via BloodHound CE: Administration -> File Ingest" -ForegroundColor DarkGray