<#
.SYNOPSIS
    [Custom] Federated domains are expected and their federation settings are reviewed.
#>
function Test-Assessment-90001 {
    [ZtTest(
        Category = 'Hybrid infrastructure',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90001,
        Title = 'Federated domains are expected and their trust settings are reviewed',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking federated domains'
    Write-ZtProgress -Activity $activity -Status 'Getting domains'

    $expected = @(Get-ZtCustomSetting -Name 'ExpectedFederatedDomains' -Default @()) | ForEach-Object { "$_".ToLowerInvariant() }
    $domains = @(Invoke-ZtGraphRequest -RelativeUri 'domains' -ApiVersion v1.0)
    $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })

    $rows = foreach ($domain in $federated) {
        Write-ZtProgress -Activity $activity -Status "Reading federation for $($domain.id)"
        $cfg = $null
        try {
            $cfg = @(Invoke-ZtGraphRequest -RelativeUri "domains/$($domain.id)/federationConfiguration" -ApiVersion v1.0 -ErrorAction Stop) | Select-Object -First 1
        }
        catch { Write-PSFMessage -Level Warning "Could not read federation configuration for $($domain.id): $_" }

        $certExpiry = $null
        if ($cfg.signingCertificate) {
            try {
                $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($cfg.signingCertificate))
                $certExpiry = $cert.NotAfter.ToString('yyyy-MM-dd')
            }
            catch { $certExpiry = 'Unreadable' }
        }

        $isExpected = $expected -contains $domain.id.ToLowerInvariant()
        [pscustomobject]@{
            Domain           = $domain.id
            Expected         = if ($isExpected) { 'Yes' } else { '**No**' }
            IssuerUri        = $cfg.issuerUri
            SignInHost       = if ($cfg.passiveSignInUri) { ([uri]$cfg.passiveSignInUri).Host } else { $null }
            MfaBehavior      = $cfg.federatedIdpMfaBehavior
            Protocol         = $cfg.preferredAuthenticationProtocol
            SigningCertUntil = $certExpiry
            NextSigningCert  = if ($cfg.nextSigningCertificate) { 'Present' } else { '-' }
            IsExpected       = $isExpected
        }
    }
    $rows = @($rows)

    $unexpected = @($rows | Where-Object { -not $_.IsExpected })
    $params = @{
        TestId = '90001'
        Title  = 'Federated domains are expected and their trust settings are reviewed'
    }

    if ($federated.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No domains in this tenant are federated with an external identity provider.'
    }
    elseif ($expected.Count -eq 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "This tenant has $($federated.Count) federated domain(s). Add the ones you expect to ``ExpectedFederatedDomains`` in the config file so the next run flags anything new.`n`n%TestResult%"
    }
    elseif ($unexpected.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unexpected.Count) federated domain(s) are not in ``ExpectedFederatedDomains``. An unexpected federated domain lets whoever controls that identity provider sign in as users of the domain.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All $($federated.Count) federated domain(s) are expected. Review the settings below for changes.`n`n%TestResult%"
    }

    $md = "`n## Federated domains`n`n"
    $md += ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Domain', 'Expected', 'IssuerUri', 'SignInHost', 'MfaBehavior', 'Protocol', 'SigningCertUntil', 'NextSigningCert'
    $md += "`n``MfaBehavior`` set to *acceptIfMfaDoneByFederatedIdp* or *enforceMfaByFederatedIdp* means Entra trusts MFA claims from that identity provider."
    $params.Result = $params.Result -replace '%TestResult%', $md

    Add-ZtTestResultDetail @params
}
