<#
.SYNOPSIS
    [Custom] Only approved external organizations hold directory roles (GDAP/DAP partners).
#>
function Test-Assessment-90005 {
    [ZtTest(
        Category = 'Privileged access',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90005,
        Title = 'Only approved external organizations hold directory roles',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking external organizations with directory roles' -Status 'Reading role assignments'

    $tenantId = "$((Get-MgContext).TenantId)".ToLowerInvariant()
    $approved = @(Get-ZtCustomSetting -Name 'ApprovedPartnerTenantIds' -Default @()) | ForEach-Object { "$_".ToLowerInvariant() }

    $sql = @"
SELECT
    cast(r.principalOrganizationId as varchar)          as organizationId,
    cast(r.principalId as varchar)                      as principalId,
    cast(r.principal.displayName as varchar)            as principalDisplayName,
    cast(r.principal."@odata.type" as varchar)          as principalType,
    rd.displayName                                      as roleDisplayName,
    cast(r.directoryScopeId as varchar)                 as directoryScopeId
FROM main."RoleAssignment" r
LEFT JOIN main."RoleDefinition" rd ON r.roleDefinitionId = rd.id
WHERE r.principalOrganizationId IS NOT NULL
  AND lower(cast(r.principalOrganizationId as varchar)) <> '$tenantId'
"@
    $assignments = @(Invoke-DatabaseQuery -Database $Database -Sql $sql)

    $rows = @($assignments | Group-Object organizationId | ForEach-Object {
        $orgId = $_.Name
        $name = $orgId
        try {
            $info = Invoke-ZtGraphRequest -RelativeUri "tenantRelationships/findTenantInformationByTenantId(tenantId='$orgId')" -ApiVersion v1.0 -ErrorAction Stop
            if ($info.displayName) { $name = "$($info.displayName) ($($info.defaultDomainName))" }
        }
        catch { Write-PSFMessage -Level Verbose "Could not resolve tenant ${orgId}: $_" }
        $isApproved = $approved -contains $orgId.ToLowerInvariant()
        [pscustomobject]@{
            Organization = $name
            TenantId     = $orgId
            Roles        = @($_.Group.roleDisplayName | Sort-Object -Unique)
            Principals   = @($_.Group | ForEach-Object { if ($_.principalDisplayName) { $_.principalDisplayName } else { $_.principalId } } | Sort-Object -Unique).Count
            Approved     = if ($isApproved) { 'Yes' } else { '**No**' }
            IsApproved   = $isApproved
        }
    })

    $unapproved = @($rows | Where-Object { -not $_.IsApproved })
    $params = @{ TestId = '90005'; Title = 'Only approved external organizations hold directory roles' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No principals from other organizations hold active directory roles in this tenant.'
    }
    elseif ($unapproved.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unapproved.Count) external organization(s) hold directory roles and are not in ``ApprovedPartnerTenantIds``. Partner (GDAP/DAP) access has been used as a supply-chain route into customer tenants; every external role holder should be known and least-privileged.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All external organizations with directory roles are approved. Review the roles they hold.`n`n%TestResult%"
    }

    $md = "`n## External organizations with active directory roles`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Organization', 'TenantId', 'Roles', 'Principals', 'Approved')
    $md += "`nGuest accounts that belong to your own tenant don't appear here; this list is principals homed in another tenant (for example GDAP partner groups).`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
