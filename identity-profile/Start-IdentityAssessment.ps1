<#
.SYNOPSIS
    Runs the customised Zero Trust Assessment: Identity + AI pillars, settings-and-policies focus, targeted exports.

.DESCRIPTION
    Loads the module from this repository clone (not the PowerShell Gallery), applies identity-assessment.config.json,
    connects to Microsoft Graph with the trimmed scope list in graph-scopes.json, and runs only the selected tests.

    What it changes compared with a plain Invoke-ZtAssessment:
      + Only Identity and AI pillar tests run, minus the IDs in ExcludeTests, plus the custom 9xxxx tests.
      + Bulk exports in ExcludeExports are skipped (applications, service principals, sign-in logs, devices).
      + Users and registration details are exported only for privileged and break-glass accounts.
      + Only the Graph scopes in graph-scopes.json are requested and checked.

.PARAMETER ConfigPath
    Path to the config file. Defaults to identity-assessment.config.json next to this script.

.PARAMETER ListTests
    Print the tests that would run and exit without connecting.

.PARAMETER Resume
    Reuse the export and database from a previous run in the same Path (skips data collection).

.EXAMPLE
    PS> ./Start-IdentityAssessment.ps1 -ListTests

    Shows the selected tests without connecting.

.EXAMPLE
    PS> ./Start-IdentityAssessment.ps1

    Runs the assessment with the settings in identity-assessment.config.json.
#>
[CmdletBinding()]
param (
    [string]
    $ConfigPath = (Join-Path $PSScriptRoot 'identity-assessment.config.json'),

    [switch]
    $ListTests,

    [switch]
    $Resume
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'PowerShell 7 or later is required.' }

#region Load config and module
$ConfigPath = (Resolve-Path $ConfigPath).Path
$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$scopeFile = Get-Content -Path (Join-Path $PSScriptRoot 'graph-scopes.json') -Raw | ConvertFrom-Json
$scopes = @($scopeFile.Scopes.Scope)

$modulePath = Join-Path $PSScriptRoot '..' 'src' 'powershell' 'ZeroTrustAssessment.psd1'
Write-Host "Loading ZeroTrustAssessment from $modulePath" -ForegroundColor DarkGray
Import-Module $modulePath -Force

# Settings read by the patched module
Set-PSFConfig -FullName 'ZeroTrustAssessment.Custom.Pillars' -Value @('Identity', 'AI')
Set-PSFConfig -FullName 'ZeroTrustAssessment.Custom.TargetedMode' -Value $true
Set-PSFConfig -FullName 'ZeroTrustAssessment.Custom.ExcludeExports' -Value @($config.ExcludeExports)
Set-PSFConfig -FullName 'ZeroTrustAssessment.Custom.Settings' -Value $config.TestSettings
Set-PSFConfig -FullName 'ZeroTrustAssessment.Custom.GraphScopes' -Value $scopes
#endregion

#region Select tests
$excluded = [System.Collections.Generic.HashSet[string]]::new()
foreach ($list in $config.ExcludeTests.PSObject.Properties | Where-Object { $_.Name -notlike '_*' }) {
    foreach ($id in @($list.Value)) { $null = $excluded.Add([string]$id) }
}
$candidates = @(Get-ZtTest -Pillar 'Identity', 'AI')
$selected = @($candidates | Where-Object { -not $excluded.Contains([string]$_.TestId) } | Sort-Object { [int]$_.TestId })
$custom = @($selected | Where-Object { [int]$_.TestId -ge 90000 })

Write-Host ''
Write-Host "Tests selected: $($selected.Count)  (upstream: $($selected.Count - $custom.Count), custom: $($custom.Count), excluded: $($candidates.Count - $selected.Count))" -ForegroundColor Cyan

if ($ListTests) {
    $selected | Select-Object TestId, @{ n = 'Pillar'; e = { $_.Pillar -join ',' } }, Title | Format-Table -AutoSize -Wrap
    return
}
#endregion

#region Pre-flight checks
if ($config.TenantId -like 'REPLACE*') { throw "Set TenantId in $ConfigPath first." }
$bg = @($config.GlobalSettings.EmergencyAccessAccounts)
if ($bg.Count -eq 0 -or @($bg | Where-Object { "$($_.UserPrincipalName)$($_.Id)" -like 'REPLACE*' }).Count -gt 0) {
    throw "Set your break-glass accounts in GlobalSettings.EmergencyAccessAccounts in $ConfigPath first."
}
#endregion

#region Connect
$services = @('Graph')
if ($config.ConnectAzure) { $services += 'Azure' }
$connectParams = @{ Service = $services; TenantId = $config.TenantId }
if ($config.UseDeviceCode) { $connectParams.UseDeviceCode = $true }
Connect-ZtAssessment @connectParams

$granted = @((Get-MgContext).Scopes)
$missing = @($scopes | Where-Object { $granted -notcontains $_ })
if ($missing.Count -gt 0) {
    throw "Your token is missing these scopes: $($missing -join ', '). Run Grant-IdentityAssessmentConsent.ps1 first."
}
#endregion

#region Run
Set-PSFConfig -FullName 'ZeroTrustAssessment.ThrottleLimit.Export' -Value ([int]($config.ThrottleLimit.Export ?? 3))
Set-PSFConfig -FullName 'ZeroTrustAssessment.ThrottleLimit.Tests' -Value ([int]($config.ThrottleLimit.Tests ?? 3))

$runParams = @{
    ConfigurationFile = $ConfigPath
    Pillar            = 'All'   # Scope is limited by the Custom.Pillars setting and the test list
    Tests             = @($selected.TestId | ForEach-Object { [string]$_ })
}
if ($config.DisableTelemetry) { $runParams.DisableTelemetry = $true }
if ($config.NoBrowser) { $runParams.NoBrowser = $true }
if ($Resume) { $runParams.Resume = $true }

Invoke-ZtAssessment @runParams
#endregion
