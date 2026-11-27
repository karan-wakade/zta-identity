<#
.SYNOPSIS
    [Custom] Conditional Access policies don't reference deleted users, groups or roles.
#>
function Test-Assessment-90008 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce', 'External'),
        TestId = 90008,
        Title = "Conditional Access policies don't reference deleted users, groups or roles",
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    $activity = 'Checking Conditional Access references'
    Write-ZtProgress -Activity $activity -Status 'Getting policies'

    $policies = @(Get-ZtConditionalAccessPolicy)
    $refs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $policies) {
        foreach ($prop in 'includeUsers', 'excludeUsers', 'includeGroups', 'excludeGroups', 'includeRoles', 'excludeRoles') {
            foreach ($id in @($p.conditions.users.$prop)) {
                if ($id -as [guid]) { $refs.Add([pscustomobject]@{ Policy = $p.displayName; State = $p.state; Property = $prop; Id = [string]$id }) }
            }
        }
    }

    Write-ZtProgress -Activity $activity -Status "Resolving $($refs.Count) references"
    $existing = Resolve-ZtCustomDirectoryObject -Id @($refs | Where-Object { $_.Property -notlike '*Roles' } | ForEach-Object Id)
    $roleIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($rd in @(Invoke-ZtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'templateId' -ApiVersion v1.0)) {
        if ($rd.id) { $null = $roleIds.Add([string]$rd.id) }
        if ($rd.templateId) { $null = $roleIds.Add([string]$rd.templateId) }
    }

    $missing = @($refs | Where-Object {
        if ($_.Property -like '*Roles') { -not $roleIds.Contains($_.Id) } else { -not $existing.ContainsKey($_.Id) }
    })

    $params = @{ TestId = '90008'; Title = "Conditional Access policies don't reference deleted users, groups or roles" }
    if ($missing.Count -eq 0) {
        $params.Status = $true
        $params.Result = "All $($refs.Count) user, group and role references in $($policies.Count) Conditional Access policies resolve to existing objects."
    }
    else {
        $params.Status = $false
        $params.Result = "$($missing.Count) reference(s) point at objects that no longer exist. A deleted *included* group means the policy silently stops applying to the people it was written for; a deleted *excluded* object is clutter that hides real exclusions.`n`n%TestResult%"
    }

    $md = "`n## References to missing objects`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $missing -Column 'Policy', 'State', 'Property', 'Id')
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
