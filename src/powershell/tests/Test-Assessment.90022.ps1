<#
.SYNOPSIS
    [Custom] Groups excluded from Conditional Access are protected from tampering.
#>
function Test-Assessment-90022 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Medium',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90022,
        Title = 'Groups excluded from Conditional Access are protected from tampering',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    $activity = 'Checking groups used in Conditional Access exclusions'
    Write-ZtProgress -Activity $activity -Status 'Getting policies'

    $policies = @(Get-ZtConditionalAccessPolicy | Where-Object { $_.state -eq 'enabled' })
    $usedIn = @{}
    foreach ($p in $policies) {
        foreach ($id in @($p.conditions.users.excludeGroups)) {
            if ($id -as [guid]) { $usedIn[[string]$id] = @($usedIn[[string]$id]) + @($p.displayName) }
        }
    }
    if ($usedIn.Count -eq 0) {
        Add-ZtTestResultDetail -TestId '90022' -Title 'Groups excluded from Conditional Access are protected from tampering' -Status $true -Result 'No enabled Conditional Access policy excludes a group.'
        return
    }

    Write-ZtProgress -Activity $activity -Status "Reading $($usedIn.Count) groups"
    $groups = @{}; $failed = 0
    foreach ($r in Invoke-ZtGraphBatchRequest -Path 'groups/{0}?$select=id,displayName,isAssignableToRole,isManagementRestricted,groupTypes,membershipRule,onPremisesSyncEnabled' -ArgumentList @($usedIn.Keys) -ApiVersion beta -Matched -ErrorAction SilentlyContinue) {
        if ($r.Success) { $groups[[string]$r.Argument] = @($r.Result)[0] }
        elseif ($r.Status -ne 404) { $failed++ }   # Deleted groups are reported by 90008
    }
    $owners = @{}; $ownersFailed = 0
    if ($groups.Count -gt 0) {
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'groups/{0}/owners?$select=id' -ArgumentList @($groups.Keys) -Matched -ErrorAction SilentlyContinue) {
            if ($r.Success) { $owners[[string]$r.Argument] = @($r.Result | Where-Object { $_.id }).Count } else { $ownersFailed++ }
        }
    }

    $rows = @($groups.Values | ForEach-Object {
        $id = [string]$_.id
        $protection = if ($_.isAssignableToRole) { 'Role-assignable' } elseif ($_.isManagementRestricted) { 'Restricted admin unit' } else { $null }
        [pscustomobject]@{
            Group        = $_.displayName
            ObjectId     = $id
            Protection   = if ($protection) { $protection } else { '**None**' }
            ManagedBy    = if ($_.onPremisesSyncEnabled) { 'On-premises AD' } elseif (@($_.groupTypes) -contains 'DynamicMembership') { "Dynamic rule: $($_.membershipRule)" } else { 'Assigned' }
            Owners       = if ($owners.ContainsKey($id)) { "$($owners[$id])" } else { '?' }
            ExcludedFrom = @($usedIn[$id] | Where-Object { $_ } | Sort-Object -Unique)
            IsProtected  = [bool]$protection
        }
    } | Sort-Object IsProtected, Group)

    $open = @($rows | Where-Object { -not $_.IsProtected })
    $params = @{ TestId = '90022'; Title = 'Groups excluded from Conditional Access are protected from tampering' }
    if ($open.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($open.Count) of $($rows.Count) group(s) excluded from enabled policies can be edited by group owners, Groups Administrators, User Administrators or any app that can write groups. Joining one of these groups removes the policy's controls without touching the policy itself.`n`n%TestResult%"
    }
    elseif ($failed) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$failed excluded group(s) could not be read. The groups that were read are protected.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All $($rows.Count) group(s) excluded from enabled policies are role-assignable or in a restricted management administrative unit.`n`n%TestResult%"
    }
    $md = "`n## Groups excluded from enabled policies`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Group', 'ObjectId', 'Protection', 'ManagedBy', 'Owners', 'ExcludedFrom')
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
