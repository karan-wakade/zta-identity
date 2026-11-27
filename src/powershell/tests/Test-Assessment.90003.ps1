<#
.SYNOPSIS
    [Custom] Inbound cross-tenant trust and automatic redemption are not granted by default.
#>
function Test-Assessment-90003 {
    [ZtTest(
        Category = 'External collaboration',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90003,
        Title = 'Inbound cross-tenant trust and automatic redemption are not granted by default',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking inbound cross-tenant access'
    Write-ZtProgress -Activity $activity -Status 'Getting default policy'

    $default = Invoke-ZtGraphRequest -RelativeUri 'policies/crossTenantAccessPolicy/default' -ApiVersion beta
    Write-ZtProgress -Activity $activity -Status 'Getting partner policies'
    $partners = @(Invoke-ZtGraphRequest -RelativeUri 'policies/crossTenantAccessPolicy/partners' -ApiVersion beta)

    $defaultIssues = @()
    if ($default.inboundTrust.isMfaAccepted) { $defaultIssues += 'Default inbound trust accepts MFA from **any** external tenant' }
    if ($default.inboundTrust.isCompliantDeviceAccepted) { $defaultIssues += 'Default inbound trust accepts compliant-device claims from **any** external tenant' }
    if ($default.inboundTrust.isHybridAzureADJoinedDeviceAccepted) { $defaultIssues += 'Default inbound trust accepts hybrid-joined-device claims from **any** external tenant' }
    if ($default.automaticUserConsentSettings.inboundAllowed) { $defaultIssues += 'Default inbound automatic redemption is allowed for **any** external tenant' }
    if ($default.b2bDirectConnectInbound.usersAndGroups.accessType -eq 'allowed' -and
        @($default.b2bDirectConnectInbound.usersAndGroups.targets.target) -contains 'AllUsers') {
        $defaultIssues += 'Default B2B direct connect inbound allows all external users'
    }

    # Resolve partner tenant names (best effort)
    $rows = @(foreach ($p in $partners) {
        $trusts = @()
        if ($p.inboundTrust.isMfaAccepted) { $trusts += 'MFA' }
        if ($p.inboundTrust.isCompliantDeviceAccepted) { $trusts += 'Compliant device' }
        if ($p.inboundTrust.isHybridAzureADJoinedDeviceAccepted) { $trusts += 'Hybrid joined' }
        $autoRedeem = [bool]$p.automaticUserConsentSettings.inboundAllowed
        if ($trusts.Count -eq 0 -and -not $autoRedeem) { continue }

        $name = $p.tenantId
        try {
            $info = Invoke-ZtGraphRequest -RelativeUri "tenantRelationships/findTenantInformationByTenantId(tenantId='$($p.tenantId)')" -ApiVersion v1.0 -ErrorAction Stop
            if ($info.displayName) { $name = "$($info.displayName) ($($info.defaultDomainName))" }
        }
        catch { Write-PSFMessage -Level Verbose "Could not resolve tenant $($p.tenantId): $_" }

        [pscustomobject]@{
            Partner              = $name
            TenantId             = $p.tenantId
            InboundTrust         = if ($trusts) { $trusts } else { '-' }
            AutomaticRedemption  = if ($autoRedeem) { 'Inbound allowed' } else { '-' }
            ServiceProvider      = if ($p.isServiceProvider) { 'Yes' } else { '-' }
        }
    })

    $params = @{ TestId = '90003'; Title = 'Inbound cross-tenant trust and automatic redemption are not granted by default' }
    if ($defaultIssues.Count -gt 0) {
        $params.Status = $false
        $params.Result = "The default cross-tenant policy extends inbound trust to every external tenant. An attacker with any Entra tenant can then satisfy your MFA or device Conditional Access requirements with their own claims.`n`n%TestResult%"
    }
    elseif ($rows.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "Default inbound settings don't trust external tenants. $($rows.Count) partner tenant(s) have inbound trust or automatic redemption; confirm each one is still required.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = 'No external tenant is trusted for MFA or device claims and automatic redemption is off.'
    }

    $md = ''
    if ($defaultIssues.Count -gt 0) {
        $md += "`n## Default policy findings`n`n" + (($defaultIssues | ForEach-Object { "- $_" }) -join "`n") + "`n"
    }
    $md += "`n## Partners with inbound trust or automatic redemption`n`n"
    $md += ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Partner', 'TenantId', 'InboundTrust', 'AutomaticRedemption', 'ServiceProvider'
    $md += "`n[Open cross-tenant access settings](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/CompanyRelationshipsMenuBlade/~/CrossTenantAccessSettings)`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
