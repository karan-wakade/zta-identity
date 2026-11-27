<#
.SYNOPSIS
    [Custom] Authentication method policy hardening: email OTP, system-preferred MFA and registration campaign.
#>
function Test-Assessment-90012 {
    [ZtTest(
        Category = 'Credential management',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90012,
        Title = 'Weak MFA fallbacks are off and users are steered to strong methods',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking authentication methods policy' -Status 'Getting policy'

    $policy = Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationMethodsPolicy' -ApiVersion beta
    $cfg = @{}
    foreach ($m in @($policy.authenticationMethodConfigurations)) { $cfg[$m.id] = $m }

    $email = $cfg['Email']
    $emailForMembers = $email.state -eq 'enabled' -and @($email.includeTargets.id) -contains 'all_users'
    $sysPref = $policy.systemCredentialPreferences.state
    $campaign = $policy.registrationEnforcement.authenticationMethodsRegistrationCampaign
    $softwareOath = $cfg['SoftwareOath']
    $authenticator = $cfg['MicrosoftAuthenticator']
    $otpInAuthenticator = $authenticator.isSoftwareOathEnabled

    $rows = @(
        [pscustomobject]@{ Setting = 'Email OTP for member users'; Value = $(if ($emailForMembers) { 'Enabled for all users' } elseif ($email.state -eq 'enabled') { 'Enabled for selected groups' } else { 'Disabled' })
            Status = $(if ($emailForMembers) { '**Fail**' } else { 'Pass' }); Why = 'Email OTP should only serve B2B guests; for members it makes a mailbox compromise an MFA bypass' }
        [pscustomobject]@{ Setting = 'System-preferred MFA'; Value = $sysPref
            Status = $(if ($sysPref -in 'enabled', 'default') { 'Pass' } else { '**Fail**' }); Why = 'Prompts users for their strongest registered method instead of the one they last used' }
        [pscustomobject]@{ Setting = 'Registration campaign'; Value = $campaign.state
            Status = $(if ($campaign.state -in 'enabled', 'default') { 'Pass' } else { 'Review' }); Why = 'Nudges users still on SMS/voice to register Microsoft Authenticator' }
        [pscustomobject]@{ Setting = 'Software OATH tokens'; Value = $softwareOath.state
            Status = $(if ($softwareOath.state -eq 'enabled') { 'Review' } else { 'Pass' }); Why = 'Third-party OTP apps are phishable and give no sign-in context' }
        [pscustomobject]@{ Setting = 'OTP codes in Microsoft Authenticator'; Value = $otpInAuthenticator
            Status = $(if ($otpInAuthenticator) { 'Review' } else { 'Pass' }); Why = 'Codes can be phished; push with number matching or passkeys are stronger' }
    )

    $failed = @($rows | Where-Object Status -eq '**Fail**')
    $review = @($rows | Where-Object Status -eq 'Review')
    $params = @{ TestId = '90012'; Title = 'Weak MFA fallbacks are off and users are steered to strong methods' }
    if ($failed.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($failed.Count) setting(s) leave a weak MFA path open.`n`n%TestResult%"
    }
    elseif ($review.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "No failing settings. $($review.Count) setting(s) are worth reviewing against your MFA roadmap.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "Authentication method settings steer users to strong methods.`n`n%TestResult%"
    }

    $md = "`n## Authentication methods policy`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Setting', 'Value', 'Status', 'Why')
    $md += "`n[Open authentication methods](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/AdminAuthMethods)`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
