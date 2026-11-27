<#
.SYNOPSIS
    [Custom] External authentication methods are expected and scoped.
#>
function Test-Assessment-90002 {
    [ZtTest(
        Category = 'Credential management',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90002,
        Title = 'External authentication methods are expected and scoped',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking external authentication methods' -Status 'Getting authentication methods policy'

    $expected = @(Get-ZtCustomSetting -Name 'ExpectedExternalAuthMethods' -Default @())
    $policy = Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationMethodsPolicy' -ApiVersion beta
    $eams = @($policy.authenticationMethodConfigurations | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.externalAuthenticationMethodConfiguration' })

    $rows = @(foreach ($eam in $eams) {
        $targets = @($eam.includeTargets | ForEach-Object { if ($_.id -eq 'all_users') { 'All users' } else { "$($_.targetType): $($_.id)" } })
        $isExpected = ($expected -contains $eam.displayName) -or ($expected -contains $eam.appId)
        [pscustomobject]@{
            Name         = $eam.displayName
            State        = $eam.state
            AppId        = $eam.appId
            DiscoveryUrl = $eam.openIdConnectSetting.discoveryUrl
            ClientId     = $eam.openIdConnectSetting.clientId
            Targets      = $targets
            Expected     = if ($isExpected) { 'Yes' } else { '**No**' }
            IsExpected   = $isExpected
        }
    })

    $enabled = @($rows | Where-Object { $_.State -eq 'enabled' })
    $unexpected = @($enabled | Where-Object { -not $_.IsExpected })
    $params = @{ TestId = '90002'; Title = 'External authentication methods are expected and scoped' }

    if ($enabled.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No external authentication methods are enabled. MFA can only be satisfied by Entra-native methods.'
    }
    elseif ($unexpected.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unexpected.Count) enabled external authentication method(s) are not in ``ExpectedExternalAuthMethods``. An external provider can satisfy MFA for every user it targets, so whoever controls it controls your second factor.`n`n%TestResult%"
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "External authentication methods are enabled and expected. Confirm they target only the users who need them.`n`n%TestResult%"
    }

    $md = "`n## External authentication methods`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Name', 'State', 'Expected', 'AppId', 'DiscoveryUrl', 'Targets')
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
