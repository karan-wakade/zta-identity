<#
.SYNOPSIS
    [Custom] Self-service tenant entry points and legacy MSOnline access are blocked.
#>
function Test-Assessment-90010 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90010,
        Title = 'Self-service tenant entry points and legacy MSOnline access are blocked',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking authorization policy' -Status 'Getting authorization policy'

    $policy = @(Invoke-ZtGraphRequest -RelativeUri 'policies/authorizationPolicy' -ApiVersion beta) | Select-Object -First 1
    $d = $policy.defaultUserRolePermissions

    $checks = @(
        [pscustomobject]@{ Level = 'Required'; Setting = 'allowEmailVerifiedUsersToJoinOrganization'; Expected = $false; Actual = $policy.allowEmailVerifiedUsersToJoinOrganization
            Why = 'Anyone with a matching email domain can create an account in the tenant (viral / self-service sign-up)' }
        [pscustomobject]@{ Level = 'Required'; Setting = 'allowedToSignUpEmailBasedSubscriptions'; Expected = $false; Actual = $policy.allowedToSignUpEmailBasedSubscriptions
            Why = 'Users can sign up for self-service trials and subscriptions, which can add accounts and unmanaged services' }
        [pscustomobject]@{ Level = 'Required'; Setting = 'blockMsolPowerShell'; Expected = $true; Actual = $policy.blockMsolPowerShell
            Why = 'The retired MSOnline module bypasses newer controls and is still used by attack tooling' }
        [pscustomobject]@{ Level = 'Recommended'; Setting = 'defaultUserRolePermissions.allowedToCreateSecurityGroups'; Expected = $false; Actual = $d.allowedToCreateSecurityGroups
            Why = 'User-created security groups can be granted access or used in policies without review' }
        [pscustomobject]@{ Level = 'Recommended'; Setting = 'allowUserConsentForRiskyApps'; Expected = $false; Actual = [bool]$policy.allowUserConsentForRiskyApps
            Why = 'Users can consent to apps that Entra flags as risky' }
    )
    foreach ($c in $checks) {
        $c | Add-Member -NotePropertyName Status -NotePropertyValue $(if ($c.Actual -eq $c.Expected) { 'Pass' } elseif ($c.Level -eq 'Required') { '**Fail**' } else { 'Review' })
    }

    $failed = @($checks | Where-Object { $_.Level -eq 'Required' -and $_.Actual -ne $_.Expected })
    $review = @($checks | Where-Object { $_.Level -eq 'Recommended' -and $_.Actual -ne $_.Expected })

    $params = @{ TestId = '90010'; Title = 'Self-service tenant entry points and legacy MSOnline access are blocked' }
    if ($failed.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($failed.Count) required setting(s) are not hardened.`n`n%TestResult%"
    }
    elseif ($review.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "Required settings are hardened. $($review.Count) recommended setting(s) are still open; confirm they are intentional.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All settings are hardened.`n`n%TestResult%"
    }

    $md = "`n## Authorization policy`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $checks -Column 'Level', 'Setting', 'Actual', 'Expected', 'Status', 'Why')
    $md += "`n[Open user settings](https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/UserSettings)`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
