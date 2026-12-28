<#
.SYNOPSIS
    Consents the identity profile's Graph scopes for your own account only, then verifies the grant.

.DESCRIPTION
    Signs in to Microsoft Graph PowerShell with exactly the scopes in graph-scopes.json. The consent prompt
    appears for any scope not yet granted to your account. Run it with Application Administrator (or Cloud
    Application Administrator) active and Privileged Role Administrator / Global Administrator NOT active:
    those two roles are the only ones that show "Consent on behalf of your organization", so without them the
    grant can only be for you.

    After sign-in it lists your personal delegated grant for Microsoft Graph PowerShell and shows its
    consent type, which must be 'Principal' (just you), never 'AllPrincipals' (tenant-wide).

.PARAMETER TenantId
    Tenant ID or verified domain. Defaults to TenantId in identity-assessment.config.json.

.PARAMETER ShowOnly
    Print the scope list and exit without signing in.

.EXAMPLE
    PS> ./Grant-IdentityAssessmentConsent.ps1 -ShowOnly

    Prints the scopes that will be requested.

.EXAMPLE
    PS> ./Grant-IdentityAssessmentConsent.ps1

    Signs in, consents missing scopes for your account and verifies the grant.
#>
[CmdletBinding()]
param (
    [string]
    $TenantId,

    [switch]
    $ShowOnly
)

$ErrorActionPreference = 'Stop'
$scopeFile = Get-Content -Path (Join-Path $PSScriptRoot 'graph-scopes.json') -Raw | ConvertFrom-Json
$scopes = @($scopeFile.Scopes.Scope)

Write-Host "Scopes requested ($($scopes.Count), all delegated and read-only):" -ForegroundColor Cyan
$scopeFile.Scopes | Select-Object Scope, @{ n = 'New vs ZTA run'; e = { if ($_.New) { 'NEW' } else { '' } } }, UsedBy | Format-Table -AutoSize -Wrap
if ($ShowOnly) { return }

if (-not $TenantId) {
    $configFile = Join-Path $PSScriptRoot 'identity-assessment.config.local.json'
    if (-not (Test-Path $configFile)) { $configFile = Join-Path $PSScriptRoot 'identity-assessment.config.json' }
    $config = Get-Content -Path $configFile -Raw | ConvertFrom-Json
    $TenantId = $config.TenantId
}
if (-not $TenantId -or $TenantId -like 'REPLACE*') { throw 'Pass -TenantId or set TenantId in identity-assessment.config.json.' }

# Use the module's pinned Microsoft.Graph.Authentication version
Import-Module (Join-Path $PSScriptRoot '..' 'src' 'powershell' 'ZeroTrustAssessment.psd1') -Force

Write-Host ''
Write-Host 'At the consent prompt: if you see "Consent on behalf of your organization", leave it UNCHECKED.' -ForegroundColor Yellow
Connect-MgGraph -TenantId $TenantId -Scopes $scopes -ContextScope Process -NoWelcome

$ctx = Get-MgContext
$missing = @($scopes | Where-Object { $ctx.Scopes -notcontains $_ })
if ($missing) { Write-Warning "Still missing after sign-in: $($missing -join ', ')" }
else { Write-Host "All $($scopes.Count) scopes are present in your token." -ForegroundColor Green }

# Verify the stored grant is personal, not tenant-wide
$me = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/me?$select=id,userPrincipalName'
$sp = (Invoke-MgGraphRequest -Method GET -Uri "v1.0/servicePrincipals?`$filter=appId eq '14d82eec-204b-4c2f-b7e8-296a70dab67e'&`$select=id").value | Select-Object -First 1
$grants = (Invoke-MgGraphRequest -Method GET -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)'").value
$mine = @($grants | Where-Object { $_.principalId -eq $me.id })
$tenantWide = @($grants | Where-Object { $_.consentType -eq 'AllPrincipals' })

Write-Host ''
Write-Host "Delegated grants for Microsoft Graph PowerShell:" -ForegroundColor Cyan
foreach ($g in $mine) { Write-Host "  Yours ($($me.userPrincipalName)): consentType=$($g.consentType)" }
if ($tenantWide) {
    Write-Warning "A tenant-wide (AllPrincipals) grant exists for Microsoft Graph PowerShell. Check whether it was created just now (audit log: 'Consent to application', ConsentContext.OnBehalfOfAll = True) and revoke it if so."
}
Write-Host ''
Write-Host 'Also confirm in Entra audit logs: Consent to application -> OnBehalfOfAll = False, ConsentType = Principal.' -ForegroundColor DarkGray

Disconnect-MgGraph | Out-Null
