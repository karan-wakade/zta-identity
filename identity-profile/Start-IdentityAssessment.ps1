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

.PARAMETER FreshSignIn
    If the sign-in has no Global Reader role (old token, or Windows picked the wrong account), removes
    that account's cached sign-in and prompts again. Other apps that use the Windows sign-in may ask you to sign in again.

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
    $Resume,

    [switch]
    $FreshSignIn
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

# Roles that can read everything this assessment needs
$readerRoles = @{
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    '5d6b6bb7-de71-4623-b4af-96380a352509' = 'Security Reader'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
}

function Get-SessionRole {
    # Token: roles inside the access token (wids claim). Active: roles Entra says the account has right now.
    # Either is $null when it could not be read.
    $result = [pscustomobject]@{ Token = $null; Active = $null; IssuedAt = $null }
    try {
        $response = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/me?$select=id' -OutputType HttpResponseMessage
        $payload = $response.RequestMessage.Headers.Authorization.Parameter.Split('.')[1].Replace('-', '+').Replace('_', '/')
        $payload = $payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')
        $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
        $result.Token = @($claims.wids | Where-Object { $_ -and $readerRoles.ContainsKey($_) } | ForEach-Object { $readerRoles[$_] })
        if ($claims.iat) { $result.IssuedAt = [DateTimeOffset]::FromUnixTimeSeconds([long]$claims.iat).LocalDateTime }
    }
    catch { Write-Verbose "Could not read roles from the token: $_" }
    try {
        $live = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=displayName,roleTemplateId' -OutputType PSObject
        $result.Active = @($live.value | Where-Object { $_.roleTemplateId })
    }
    catch { Write-Verbose "Could not read active roles: $_" }
    $result
}

$session = $null
foreach ($attempt in 1, 2) {
    $context = Get-MgContext
    Write-Host "Signed in as $($context.Account) (tenant $($context.TenantId))" -ForegroundColor Cyan

    $missing = @($scopes | Where-Object { @($context.Scopes) -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw "Your token is missing these scopes: $($missing -join ', '). Run Grant-IdentityAssessmentConsent.ps1 first, signed in as the account you run this with."
    }

    $session = Get-SessionRole
    if ($null -eq $session.Token -or $session.Token.Count -gt 0) { break }

    # Either the token predates the role activation, or Windows picked another account. A new sign-in fixes both.
    if ($FreshSignIn -and $attempt -eq 1) {
        Write-Host 'This sign-in has no Global Reader role. Clearing it. Pick the account you activated the role on...' -ForegroundColor Yellow
        $signOut = @{ ErrorAction = 'Ignore' }
        if ((Get-Command Disconnect-MgGraph).Parameters.ContainsKey('SignOutFromBroker')) { $signOut.SignOutFromBroker = $true }
        Disconnect-MgGraph @signOut | Out-Null
        Connect-ZtAssessment @connectParams
        continue
    }

    $activeReaders = @($session.Active | Where-Object { $_ -and $readerRoles.ContainsKey($_.roleTemplateId) })
    if ($null -ne $session.Active -and $activeReaders.Count -eq 0) {
        $have = if ($session.Active.Count) { ($session.Active.displayName | Sort-Object) -join ', ' } else { 'none' }
        throw "$($context.Account) has no active Global Reader role in tenant $($context.TenantId). Active roles found: $have. Check that you activated the role on this account and in this tenant. If you just activated it, wait a few minutes. If this is the wrong account, run again with -FreshSignIn and pick the right one."
    }

    # The role is active (or could not be checked), but the token was issued without it
    $issued = if ($session.IssuedAt) { " (issued $($session.IssuedAt.ToString('HH:mm')))" } else { '' }
    $hint = if ($FreshSignIn) { "A new sign-in didn't help. Set `"UseDeviceCode`": true in your config file, which bypasses the Windows sign-in cache, or wait for the old token to expire." } else { 'Run again with -FreshSignIn to clear it.' }
    throw "Windows reused an old sign-in token$issued that doesn't include your Global Reader role. Closing PowerShell doesn't clear it. $hint"
}
if ($null -eq $session.Token) { Write-Warning 'Could not read roles from the token. Continuing with a test read.' }
else { Write-Host "Token roles: $($session.Token -join ', ')" -ForegroundColor DarkGray }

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
