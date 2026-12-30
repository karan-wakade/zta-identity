<#
.SYNOPSIS
    [Custom] Agent blueprints from other organizations are approved and verified.
#>
function Test-Assessment-90020 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'High',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90020,
        Title = 'Agent blueprints from other organizations are approved and verified',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking agent blueprints from other organizations' -Status 'Reading blueprint principals'

    $tenantId = "$((Get-MgContext).TenantId)".ToLowerInvariant()
    $msTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
    $approved = @(Get-ZtCustomSetting -Name 'ApprovedAgentPublisherTenantIds' -Default @()) | ForEach-Object { "$_".ToLowerInvariant() }

    $sql = @"
SELECT cast(id as varchar) as id, cast(appId as varchar) as appId, cast(displayName as varchar) as displayName, accountEnabled,
    lower(cast(appOwnerOrganizationId as varchar)) as ownerTenantId, cast(publisherName as varchar) as publisherName,
    cast(verifiedPublisher.displayName as varchar) as verifiedPublisher
FROM main."AgentIdentityBlueprintPrincipal"
"@
    $all = @(Invoke-DatabaseQuery -Database $Database -Sql $sql)
    if ($all.Count -eq 0) {
        Add-ZtTestResultDetail -SkippedBecause NotApplicable
        return
    }
    $external = @($all | Where-Object { "$($_.ownerTenantId)" -and $_.ownerTenantId -ne $tenantId -and $_.ownerTenantId -notin $msTenants })

    $agentCount = @{}
    foreach ($c in @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT cast(agentIdentityBlueprintId as varchar) as blueprintId, count(*) as agents FROM main."AgentIdentity" GROUP BY 1')) { $agentCount["$($c.blueprintId)"] = [int]$c.agents }

    $orgNames = @{}
    foreach ($orgId in @($external.ownerTenantId | Sort-Object -Unique)) {
        try {
            $info = Invoke-ZtGraphRequest -RelativeUri "tenantRelationships/findTenantInformationByTenantId(tenantId='$orgId')" -ApiVersion v1.0 -ErrorAction Stop
            if ($info.displayName) { $orgNames[$orgId] = "$($info.displayName) ($($info.defaultDomainName))" }
        }
        catch { Write-PSFMessage -Level Verbose "Could not resolve tenant ${orgId}: $_" }
    }

    $rows = @($external | ForEach-Object {
        $ok = $approved -contains $_.ownerTenantId
        $verified = "$($_.verifiedPublisher)"
        [pscustomobject]@{
            Blueprint         = $_.displayName
            Owner             = if ($orgNames[$_.ownerTenantId]) { $orgNames[$_.ownerTenantId] } elseif ("$($_.publisherName)") { $_.publisherName } else { 'Unknown' }
            OwnerTenantId     = $_.ownerTenantId
            VerifiedPublisher = if ($verified) { $verified } else { '**Not verified**' }
            Enabled           = if ($_.accountEnabled) { 'Yes' } else { 'No' }
            Agents            = if ($agentCount.ContainsKey("$($_.appId)")) { $agentCount["$($_.appId)"] } else { [int]$agentCount["$($_.id)"] }
            Approved          = if ($ok) { 'Yes' } else { '**No**' }
            IsApproved        = $ok
            IsVerified        = [bool]$verified
        }
    } | Sort-Object IsApproved, IsVerified, Blueprint)

    $open = @($rows | Where-Object { -not $_.IsApproved -and $_.Enabled -eq 'Yes' })
    $unverified = @($open | Where-Object { -not $_.IsVerified })
    $params = @{ TestId = '90020'; Title = 'Agent blueprints from other organizations are approved and verified' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = "All $($all.Count) agent blueprint(s) in this tenant are your own or Microsoft's."
    }
    elseif ($unverified.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unverified.Count) enabled agent blueprint(s) come from an outside organization that is neither a verified publisher nor on your approved list. That organization controls the blueprint's credentials, and with them the agents running in your tenant.`n`n%TestResult%"
    }
    elseif ($open.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($open.Count) enabled agent blueprint(s) come from verified outside publishers you haven't approved yet. Review them, then add the owners to ``ApprovedAgentPublisherTenantIds``.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All enabled agent blueprints from outside organizations are approved.`n`n%TestResult%"
    }
    $md = "`n## Agent blueprints from outside organizations`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Blueprint', 'Owner', 'OwnerTenantId', 'VerifiedPublisher', 'Enabled', 'Agents', 'Approved')
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
