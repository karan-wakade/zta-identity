<#
.SYNOPSIS
    [Custom] Certificate-based authentication uses high-affinity user bindings.
#>
function Test-Assessment-90015 {
    [ZtTest(
        Category = 'Credential management',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90015,
        Title = 'Certificate-based authentication uses high-affinity user bindings',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking certificate-based authentication' -Status 'Getting configuration'

    $cba = Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/X509Certificate' -ApiVersion beta
    $params = @{ TestId = '90015'; Title = 'Certificate-based authentication uses high-affinity user bindings' }
    if ($cba.state -ne 'enabled') {
        $params.Status = $true
        $params.Result = 'Certificate-based authentication is not enabled.'
        Add-ZtTestResultDetail @params
        return
    }

    $bindings = @($cba.certificateUserBindings | Sort-Object priority | ForEach-Object {
        [pscustomobject]@{
            Priority      = $_.priority
            CertField     = $_.x509CertificateField
            UserAttribute = $_.userProperty
            Affinity      = if ($_.trustAffinityLevel -eq 'low') { '**low**' } else { $_.trustAffinityLevel }
            IsLow         = $_.trustAffinityLevel -eq 'low'
        }
    })
    $low = @($bindings | Where-Object IsLow)
    $mode = $cba.authenticationModeConfiguration.x509CertificateAuthenticationDefaultMode
    $crl = $cba.crlValidationConfiguration.state

    if ($low.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($low.Count) user binding(s) use low-affinity fields (such as the certificate's UPN or email). Anyone who can get a certificate issued from a trusted CA with a chosen subject value can then sign in as that user.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All certificate user bindings use high-affinity fields.`n`n%TestResult%"
    }

    $md = "`n## Certificate user bindings`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $bindings -Column 'Priority', 'CertField', 'UserAttribute', 'Affinity')
    $md += "`n## Other settings`n`n- Default authentication mode: $(if ($mode) { $mode } else { '-' })`n- CRL validation enforcement: $(if ($crl) { $crl } else { 'not reported' })`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
