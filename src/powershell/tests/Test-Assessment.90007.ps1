<#
.SYNOPSIS
    [Custom] Objects excluded from Conditional Access policies are covered by another policy.
#>
function Test-Assessment-90007 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Medium',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce', 'External'),
        TestId = 90007,
        Title = 'Objects excluded from Conditional Access policies are covered by another policy',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    $activity = 'Checking Conditional Access exclusions'
    Write-ZtProgress -Activity $activity -Status 'Getting policies'

    # Break-glass accounts and groups are expected to be excluded everywhere
    $exempt = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @(Get-PSFConfigValue -FullName 'ZeroTrustAssessment.EmergencyAccessAccounts' -Fallback @())) { if ($a.Id) { $null = $exempt.Add([string]$a.Id) } }
    foreach ($a in @(Get-ZtEmergencyAccessAccounts -Database $Database)) { if ($a.Id) { $null = $exempt.Add([string]$a.Id) } }
    foreach ($id in @(Get-ZtCustomSetting -Name 'ExemptCaExclusionObjectIds' -Default @())) { $null = $exempt.Add([string]$id) }

    $policies = @(Get-ZtConditionalAccessPolicy)
    $enabled = @($policies | Where-Object { $_.state -eq 'enabled' })

    $kinds = @(
        @{ Kind = 'User'; Exclude = 'excludeUsers'; Include = 'includeUsers' }
        @{ Kind = 'Group'; Exclude = 'excludeGroups'; Include = 'includeGroups' }
        @{ Kind = 'Role'; Exclude = 'excludeRoles'; Include = 'includeRoles' }
    )

    $gaps = @{}
    foreach ($p in $enabled) {
        foreach ($k in $kinds) {
            foreach ($id in @($p.conditions.users.($k.Exclude))) {
                if (-not ($id -as [guid]) -or $exempt.Contains([string]$id)) { continue }
                $hasFallback = @($enabled | Where-Object { $_.id -ne $p.id -and @($_.conditions.users.($k.Include)) -contains $id }).Count -gt 0
                if ($hasFallback) { continue }
                $key = "$($k.Kind)|$id"
                if (-not $gaps.ContainsKey($key)) { $gaps[$key] = [pscustomobject]@{ Kind = $k.Kind; Id = $id; Policies = [System.Collections.Generic.List[string]]::new() } }
                $gaps[$key].Policies.Add($p.displayName)
            }
        }
    }

    # Resolve names
    Write-ZtProgress -Activity $activity -Status 'Resolving excluded objects'
    $objects = Resolve-ZtCustomDirectoryObject -Id @($gaps.Values | Where-Object Kind -ne 'Role' | ForEach-Object Id)
    $roleNames = @{}
    if (@($gaps.Values | Where-Object Kind -eq 'Role').Count -gt 0) {
        foreach ($rd in @(Invoke-ZtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'templateId', 'displayName' -ApiVersion v1.0)) {
            $roleNames[[string]$rd.templateId] = $rd.displayName
            $roleNames[[string]$rd.id] = $rd.displayName
        }
    }

    $rows = @($gaps.Values | Sort-Object Kind, Id | ForEach-Object {
        $name = if ($_.Kind -eq 'Role') { $roleNames[[string]$_.Id] } else { $o = $objects[[string]$_.Id]; if ($o.userPrincipalName) { "$($o.displayName) ($($o.userPrincipalName))" } else { $o.displayName } }
        [pscustomobject]@{
            Type        = $_.Kind
            Name        = if ($name) { $name } else { '(not found)' }
            ObjectId    = $_.Id
            ExcludedFrom = @($_.Policies | Sort-Object -Unique)
        }
    })

    $params = @{ TestId = '90007'; Title = 'Objects excluded from Conditional Access policies are covered by another policy' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = "Every user, group and role excluded from an enabled policy (other than break-glass accounts) is explicitly included in another enabled policy.`n"
    }
    else {
        $params.Status = $false
        $params.Result = "$($rows.Count) excluded object(s) are not explicitly included in any other enabled policy, so the controls they are excluded from may not apply to them at all. Exclusion groups are a common way for accounts to quietly drop out of MFA or device requirements.`n`n%TestResult%"
    }

    $md = "`n## Exclusions without a fallback policy`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Type', 'Name', 'ObjectId', 'ExcludedFrom')
    $md += "`nBreak-glass accounts from the config file are not listed. Add intentional exclusions to ``ExemptCaExclusionObjectIds`` to suppress them.`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
