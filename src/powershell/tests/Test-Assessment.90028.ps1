<#
.SYNOPSIS
    [Custom] Custom authentication strengths don't allow weak methods.
#>
function Test-Assessment-90028 {
    [ZtTest(
        Category = 'Credential management',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90028,
        Title = 'Custom authentication strengths don''t allow weak methods',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    Write-ZtProgress -Activity 'Checking custom authentication strengths' -Status 'Getting authentication strengths'

    $strengths = @(Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationStrengthPolicies' -ApiVersion v1.0 -ErrorAction Stop | Where-Object { $_.policyType -eq 'custom' })
    $policies = @(Get-ZtConditionalAccessPolicy)
    $singleFactor = @('password', 'sms', 'voice', 'federatedSingleFactor', 'x509CertificateSingleFactor', 'qrCodePin', 'softwareOath', 'hardwareOath', 'microsoftAuthenticatorPush')

    $rows = @(foreach ($s in $strengths) {
        $weak = @($s.allowedCombinations | Where-Object {
            $parts = "$_" -split ',' | ForEach-Object { $_.Trim() }
            ($parts -contains 'sms') -or ($parts -contains 'voice') -or ($parts -contains 'temporaryAccessPassMultiUse') -or (@($parts).Count -eq 1 -and $singleFactor -contains @($parts)[0])
        })
        $using = @($policies | Where-Object { $_.grantControls.authenticationStrength.id -eq $s.id })
        $inUse = @($using | Where-Object state -eq 'enabled').Count -gt 0
        [pscustomobject]@{
            Strength    = $s.displayName
            WeakMethods = @($weak | ForEach-Object { $_ -replace ',', ' + ' })
            UsedBy      = @($using | ForEach-Object { "$($_.displayName) ($($_.state))" })
            Status      = if (-not $weak.Count) { 'Pass' } elseif ($inUse) { '**Weak, in use**' } else { 'Weak, not in use' }
            IsWeak      = $weak.Count -gt 0
            InUse       = $inUse
        }
    })
    $active = @($rows | Where-Object { $_.IsWeak -and $_.InUse })
    $idle = @($rows | Where-Object { $_.IsWeak -and -not $_.InUse })
    $params = @{ TestId = '90028'; Title = 'Custom authentication strengths don''t allow weak methods' }
    if ($strengths.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'This tenant has no custom authentication strengths.'
    }
    elseif ($active.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($active.Count) custom authentication strength(s) used by enabled policies accept a weak method. The policy looks strict, but a user, or an attacker, can satisfy it with SMS, a phone call, a reusable Temporary Access Pass or a single factor.`n`n%TestResult%"
    }
    elseif ($idle.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($idle.Count) custom authentication strength(s) accept a weak method but aren't used by an enabled policy. Fix or delete them before someone uses them.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "None of the $($strengths.Count) custom authentication strength(s) accept a weak method.`n`n%TestResult%"
    }
    $md = "`n## Custom authentication strengths`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Strength', 'WeakMethods', 'UsedBy', 'Status')
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
