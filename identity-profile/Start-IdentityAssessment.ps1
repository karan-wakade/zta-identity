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
    Path to the config file. Defaults to identity-assessment.config.local.json next to this script if it exists, else identity-assessment.config.json.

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
    $ConfigPath = $(
        $local = Join-Path $PSScriptRoot 'identity-assessment.config.local.json'
        if (Test-Path $local) { $local } else { Join-Path $PSScriptRoot 'identity-assessment.config.json' }
    ),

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
# Always start from a fresh sign-in. An existing session (for example from a consent step) can hold an
# access token issued before your PIM role was activated; that token keeps its old roles for ~1 hour.
Disconnect-MgGraph -ErrorAction Ignore | Out-Null
$connectParams = @{ Service = $services; TenantId = $config.TenantId; Force = $true }
if ($config.UseDeviceCode) { $connectParams.UseDeviceCode = $true }
Connect-ZtAssessment @connectParams

$granted = @((Get-MgContext).Scopes)
$missing = @($scopes | Where-Object { $granted -notcontains $_ })
if ($missing.Count -gt 0) {
    throw "Your token is missing these scopes: $($missing -join ', '). Run Grant-IdentityAssessmentConsent.ps1 first."
}

# Check the directory roles inside the token (wids claim), not just your PIM activation
$readerRoles = @{
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    '5d6b6bb7-de71-4623-b4af-96380a352509' = 'Security Reader'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
}
$tokenRoles = $null
try {
    $response = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/me?$select=id' -OutputType HttpResponseMessage
    $jwt = $response.RequestMessage.Headers.Authorization.Parameter
    $payload = $jwt.Split('.')[1].Replace('-', '+').Replace('_', '/')
    $payload = $payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    $tokenRoles = @($claims.wids | Where-Object { $readerRoles.ContainsKey($_) } | ForEach-Object { $readerRoles[$_] })
}
catch { Write-Warning "Could not read roles from the token ($_). Continuing." }
if ($null -ne $tokenRoles) {
    if ($tokenRoles.Count -eq 0) {
        throw "Your token has no Global Reader (or equivalent) role. Activate Global Reader in PIM, wait 2-3 minutes, close this PowerShell window and run again."
    }
    Write-Host "Token roles: $($tokenRoles -join ', ')" -ForegroundColor DarkGray
}

# Probe one role-gated endpoint before spending time on exports
try { $null = Invoke-MgGraphRequest -Method GET -Uri 'beta/identity/conditionalAccess/policies?$top=1&$select=id' }
catch { throw "Reading Conditional Access policies failed ($($_.Exception.Message)). Fix this before running; most tests depend on it." }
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
