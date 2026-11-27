<#
.SYNOPSIS
    [Custom] Inbound cross-tenant synchronization is limited to expected partners.
#>
function Test-Assessment-90004 {
    [ZtTest(
        Category = 'External collaboration',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90004,
        Title = 'Inbound cross-tenant synchronization is limited to expected partners',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking inbound cross-tenant synchronization'
    Write-ZtProgress -Activity $activity -Status 'Getting partner policies'

    $expected = @(Get-ZtCustomSetting -Name 'ExpectedSyncPartnerTenantIds' -Default @()) | ForEach-Object { "$_".ToLowerInvariant() }
    $partners = @(Invoke-ZtGraphRequest -RelativeUri 'policies/crossTenantAccessPolicy/partners' -ApiVersion beta)

    $rows = @(foreach ($p in $partners) {
        Write-ZtProgress -Activity $activity -Status "Partner $($p.tenantId)"
        $sync = $null
        try {
            $sync = Invoke-ZtGraphRequest -RelativeUri "policies/crossTenantAccessPolicy/partners/$($p.tenantId)/identitySynchronization" -ApiVersion beta -ErrorAction Stop
        }
        catch {
            # 404 means no synchronization policy exists for this partner
            Write-PSFMessage -Level Verbose "No identity synchronization policy for $($p.tenantId): $_"
            continue
        }
        if (-not $sync.userSyncInbound.isSyncAllowed) { continue }

        $isExpected = $expected -contains "$($p.tenantId)".ToLowerInvariant()
        [pscustomobject]@{
            TenantId            = $p.tenantId
            Name                = $sync.displayName
            SyncInbound         = 'Allowed'
            AutomaticRedemption = if ($p.automaticUserConsentSettings.inboundAllowed) { 'Inbound allowed' } else { '-' }
            Expected            = if ($isExpected) { 'Yes' } else { '**No**' }
            IsExpected          = $isExpected
        }
    })

    $unexpected = @($rows | Where-Object { -not $_.IsExpected })
    $params = @{ TestId = '90004'; Title = 'Inbound cross-tenant synchronization is limited to expected partners' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No partner tenant is allowed to synchronize users into this tenant.'
    }
    elseif ($unexpected.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unexpected.Count) partner tenant(s) can push users into this tenant and are not in ``ExpectedSyncPartnerTenantIds``. A compromised source tenant can create accounts here that your onboarding never sees.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "Inbound synchronization is allowed only for expected partners.`n`n%TestResult%"
    }

    $md = "`n## Partners allowed to sync users inbound`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'TenantId', 'Name', 'SyncInbound', 'AutomaticRedemption', 'Expected')
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
