<#
.SYNOPSIS
    [Custom] Authentication contexts required by PIM are enforced by Conditional Access.
#>
function Test-Assessment-90025 {
    [ZtTest(
        Category = 'Privileged access',
        ImplementationCost = 'Low',
        MinimumLicense = ('P2'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90025,
        Title = 'Authentication contexts required by PIM are enforced by Conditional Access',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP2)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP2
        return
    }
    $activity = 'Checking authentication contexts used by PIM'
    Write-ZtProgress -Activity $activity -Status 'Reading PIM role settings'

    $assignments = @(Invoke-ZtGraphRequest -RelativeUri 'policies/roleManagementPolicyAssignments' -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole'" -QueryParameters @{ '$expand' = 'policy($expand=rules)' } -ApiVersion beta -ErrorAction Stop)
    $roleNames = @{}
    foreach ($rd in @(Invoke-ZtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'displayName' -ApiVersion v1.0 -ErrorAction Stop)) { $roleNames[[string]$rd.id] = $rd.displayName }

    $contexts = @{}
    foreach ($a in $assignments) {
        $rule = @($a.policy.rules | Where-Object { $_.id -eq 'AuthenticationContext_EndUser_Assignment' })[0]
        if (-not $rule.isEnabled -or -not $rule.claimValue) { continue }
        $name = if ($roleNames[[string]$a.roleDefinitionId]) { $roleNames[[string]$a.roleDefinitionId] } else { [string]$a.roleDefinitionId }
        $contexts[[string]$rule.claimValue] = @($contexts[[string]$rule.claimValue]) + @($name)
    }

    $params = @{ TestId = '90025'; Title = 'Authentication contexts required by PIM are enforced by Conditional Access' }
    if ($assignments.Count -eq 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = 'No PIM role settings were returned, so this could not be checked.'
        Add-ZtTestResultDetail @params
        return
    }
    if ($contexts.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No directory role uses an authentication context for activation. See 90013 for the MFA setting on tier-0 roles.'
        Add-ZtTestResultDetail @params
        return
    }

    $policies = @(Get-ZtConditionalAccessPolicy)
    $rows = @($contexts.Keys | Sort-Object | ForEach-Object {
        $ctx = $_
        $using = @($policies | Where-Object { @($_.conditions.applications.includeAuthenticationContextClassReferences) -contains $ctx })
        $enabled = @($using | Where-Object state -eq 'enabled')
        $controls = @($enabled | ForEach-Object {
            if ($_.grantControls.authenticationStrength.displayName) { $_.grantControls.authenticationStrength.displayName }
            $_.grantControls.builtInControls
            if ($_.sessionControls.signInFrequency.isEnabled -and $_.sessionControls.signInFrequency.frequencyInterval -eq 'everyTime') { 'reauthenticate every time' }
        } | Where-Object { $_ } | Sort-Object -Unique)
        [pscustomobject]@{
            Context  = $ctx
            Roles    = @($contexts[$ctx] | Where-Object { $_ } | Sort-Object -Unique)
            Policies = @($using | ForEach-Object { "$($_.displayName) ($($_.state))" })
            Requires = $controls
            Status   = if ($enabled.Count -eq 0) { '**Not enforced**' } elseif ($controls.Count -eq 0) { '**No controls**' } else { 'Enforced' }
            Failed   = ($enabled.Count -eq 0 -or $controls.Count -eq 0)
        }
    })
    $failedRows = @($rows | Where-Object Failed)
    $params.Status = ($failedRows.Count -eq 0)
    $params.Result = if ($params.Status) {
        "All $($rows.Count) authentication context(s) used for role activation are enforced by an enabled Conditional Access policy.`n`n%TestResult%"
    }
    else {
        "$($failedRows.Count) authentication context(s) used for role activation have no enabled Conditional Access policy that enforces a control. PIM settings show a requirement for these roles, but activating them doesn't trigger the extra check you expect.`n`n%TestResult%"
    }
    $md = "`n## Authentication contexts used by PIM`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Context', 'Roles', 'Policies', 'Requires', 'Status')
    $md += "`nThis confirms a policy exists for each context. Check that its users and exclusions cover everyone eligible for the roles.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
