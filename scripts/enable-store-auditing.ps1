#requires -RunAsAdministrator
<#
.SYNOPSIS
  Enable Windows object access auditing on the Chrome DBSC session store so that
  access by any process is recorded as Security event 4663.

.DESCRIPTION
  Part of the Eye of Sauron project (milestone 1). The device bound session store
  is a SQLite file that only the browser should touch. This script turns on the
  File System audit subcategory and places a SACL on the store file so that reads
  and writes are audited. A non browser process reading the store (threat T2) then
  shows up as Security event 4663, which the Wazuh agent forwards.

  The store file only exists after the first DBSC session has registered, so run
  this after confirming DBSC is working. Run it from an elevated PowerShell on the
  lab victim machine only. It configures auditing on the local machine and does
  nothing else.

.PARAMETER Browser
  Which browser profile store to target: Chrome, Edge, or Both. Default is Chrome.

.PARAMETER Path
  Audit a specific store file instead of the default per browser location. Useful
  for a non default Chrome profile.

.PARAMETER Remove
  Remove the audit rule this script added, for lab teardown. The audit policy
  subcategory is left enabled.

.EXAMPLE
  .\enable-store-auditing.ps1

.EXAMPLE
  .\enable-store-auditing.ps1 -Browser Both

.EXAMPLE
  .\enable-store-auditing.ps1 -Remove
#>
[CmdletBinding()]
param(
    [ValidateSet('Chrome', 'Edge', 'Both')]
    [string]$Browser = 'Chrome',

    [string]$Path,

    [switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# File System audit subcategory, referenced by GUID so the script works whatever
# the Windows display language is. The display name is "File System".
$fileSystemSubcategory = '{0CCE921D-69AE-11D9-BED3-505054503030}'

$storeRelativePath = 'Network\Device Bound Sessions'

function Resolve-StorePath {
    param([ValidateSet('Chrome', 'Edge')][string]$BrowserName)

    switch ($BrowserName) {
        'Chrome' { Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data\Default\$storeRelativePath" }
        'Edge'   { Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data\Default\$storeRelativePath" }
    }
}

function Get-TargetPath {
    if ($Path) { return @($Path) }

    switch ($Browser) {
        'Chrome' { @(Resolve-StorePath -BrowserName 'Chrome') }
        'Edge'   { @(Resolve-StorePath -BrowserName 'Edge') }
        'Both'   { @((Resolve-StorePath -BrowserName 'Chrome'), (Resolve-StorePath -BrowserName 'Edge')) }
    }
}

function Enable-FileSystemAuditing {
    Write-Host 'Enabling the File System audit subcategory (success and failure).'
    $null = auditpol /set /subcategory:"$fileSystemSubcategory" /success:enable /failure:enable
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol failed with exit code $LASTEXITCODE."
    }
}

function Set-StoreAuditRule {
    param([string]$TargetPath)

    if (-not (Test-Path -LiteralPath $TargetPath)) {
        Write-Warning "Store file not found: $TargetPath"
        Write-Warning 'Log in through the DBSC demo app first so the browser creates the store, then run this again.'
        return
    }

    # Audit the access rights a process would use to read or tamper with the store.
    $rights = [System.Security.AccessControl.FileSystemRights]'ReadData, WriteData, AppendData, ReadExtendedAttributes, ReadAttributes, Delete'
    $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
        (New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')),  # Everyone, on any display language
        $rights,
        [System.Security.AccessControl.InheritanceFlags]::None,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AuditFlags]::Success
    )

    $acl = Get-Acl -LiteralPath $TargetPath -Audit

    if ($Remove) {
        $null = $acl.RemoveAuditRuleAll($auditRule)
        Set-Acl -LiteralPath $TargetPath -AclObject $acl
        Write-Host "Removed the audit rule from: $TargetPath"
        return
    }

    $null = $acl.AddAuditRule($auditRule)
    Set-Acl -LiteralPath $TargetPath -AclObject $acl
    Write-Host "Audit rule set on: $TargetPath"
}

if (-not $Remove) {
    Enable-FileSystemAuditing
}

foreach ($target in Get-TargetPath) {
    Set-StoreAuditRule -TargetPath $target
}

if (-not $Remove) {
    Write-Host ''
    Write-Host 'Reads and writes to the store by any process will now appear as Security event 4663.'
    Write-Host 'The browser itself produces 4663 events as well. The Wazuh rule filters those out by process.'
}

Write-Host 'Done.'
