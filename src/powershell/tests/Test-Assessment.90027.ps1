<#
.SYNOPSIS
    [Custom] Apps excluded from Conditional Access are covered by another policy.
#>
function Test-Assessment-90027 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Medium',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90027,
        Title = 'Apps excluded from Conditional Access are covered by another policy',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    $activity = 'Checking apps excluded from Conditional Access'
    Write-ZtProgress -Activity $activity -Status 'Getting policies'

    $exempt = @(Get-ZtCustomSetting -Name 'ExemptCaExcludedAppIds' -Default @())
    $enabled = @(Get-ZtConditionalAccessPolicy | Where-Object { $_.state -eq 'enabled' })
    # Policies that add a requirement. Block policies commonly exclude apps on purpose.
    $require = @($enabled | Where-Object { @($_.grantControls.builtInControls) -notcontains 'block' -and (@($_.grantControls.builtInControls | Where-Object { $_ }).Count -gt 0 -or $_.grantControls.authenticationStrength.id) })

    $gaps = @{}
    foreach ($p in $require) {
        if (@($p.conditions.applications.includeApplications) -notcontains 'All') { continue }
        foreach ($app in @($p.conditions.applications.excludeApplications | Where-Object { $_ })) {
            if ($exempt -contains $app) { continue }
            $covered = @($require | Where-Object {
                $_.id -ne $p.id -and @($_.conditions.applications.excludeApplications) -notcontains $app -and
                (@($_.conditions.applications.includeApplications) -contains $app -or @($_.conditions.applications.includeApplications) -contains 'All') -and
                @($_.conditions.users.includeUsers) -contains 'All'
            }).Count -gt 0
            if (-not $covered) { $gaps[[string]$app] = @($gaps[[string]$app]) + @($p.displayName) }
        }
    }

    $names = @{ Office365 = 'Office 365 (app group)'; MicrosoftAdminPortals = 'Microsoft Admin Portals (app group)' }
    $ids = @($gaps.Keys | Where-Object { $_ -as [guid] })
    if ($ids.Count -gt 0) {
        foreach ($r in Invoke-ZtGraphBatchRequest -Path "servicePrincipals(appId='{0}')?`$select=id,displayName" -ArgumentList $ids -Matched -ErrorAction SilentlyContinue) {
            if ($r.Success) { $names[[string]$r.Argument] = @($r.Result)[0].displayName }
        }
    }
    $rows = @($gaps.Keys | ForEach-Object {
        [pscustomobject]@{ App = if ($names[$_]) { $names[$_] } else { '(not found in tenant)' }; AppId = $_; ExcludedFrom = @($gaps[$_] | Where-Object { $_ } | Sort-Object -Unique) }
    } | Sort-Object App)

    $params = @{ TestId = '90027'; Title = 'Apps excluded from Conditional Access are covered by another policy' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No app is excluded from an all-apps policy without another enabled policy that covers all users.'
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($rows.Count) app(s) are excluded from an all-apps policy, and no other enabled policy with a requirement covers them for all users. Users may reach these apps with a password alone.`n`n%TestResult%"
    }
    $md = "`n## Excluded apps without another policy`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'App', 'AppId', 'ExcludedFrom')
    $md += "`nA policy counts as cover only if it targets all users. An app protected by several narrower policies still shows up here. Add accepted exclusions to ``ExemptCaExcludedAppIds``.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
