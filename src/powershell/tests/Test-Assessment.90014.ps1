<#
.SYNOPSIS
    [Custom] Trusted named locations are not overly broad.
#>
function Test-Assessment-90014 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90014,
        Title = 'Trusted named locations are not overly broad',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    Write-ZtProgress -Activity 'Checking trusted named locations' -Status 'Getting named locations'

    $minV4 = [int](Get-ZtCustomSetting -Name 'TrustedLocationMinIPv4Prefix' -Default 16)
    $minV6 = [int](Get-ZtCustomSetting -Name 'TrustedLocationMinIPv6Prefix' -Default 32)

    $locations = @(Invoke-ZtGraphRequest -RelativeUri 'identity/conditionalAccess/namedLocations' -ApiVersion v1.0)
    $trusted = @($locations | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.ipNamedLocation' -and $_.isTrusted })

    $rows = @(foreach ($loc in $trusted) {
        foreach ($range in @($loc.ipRanges)) {
            $cidr = $range.cidrAddress
            if (-not $cidr) { continue }
            $prefix = [int]($cidr -split '/')[1]
            $isV6 = $cidr -like '*:*'
            $limit = if ($isV6) { $minV6 } else { $minV4 }
            if ($prefix -ge $limit) { continue }
            $size = if ($isV6) { "/$prefix" } else { '{0:N0} addresses' -f [math]::Pow(2, 32 - $prefix) }
            [pscustomobject]@{ Location = $loc.displayName; Range = $cidr; Size = $size; Limit = "/$limit" }
        }
    })

    # Policies that skip controls for trusted locations, for context
    $skipPolicies = @(Get-ZtConditionalAccessPolicy | Where-Object {
        $_.state -eq 'enabled' -and (@($_.conditions.locations.excludeLocations) -contains 'AllTrusted' -or
        @($_.conditions.locations.excludeLocations | Where-Object { $_ -in $trusted.id }).Count -gt 0)
    } | ForEach-Object { $_.displayName })

    $params = @{ TestId = '90014'; Title = 'Trusted named locations are not overly broad' }
    if ($trusted.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No IP-based named locations are marked as trusted.'
    }
    elseif ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = "All $($trusted.Count) trusted IP location(s) use ranges at or narrower than /$minV4 (IPv4) and /$minV6 (IPv6).`n`n%TestResult%"
    }
    else {
        $params.Status = $false
        $params.Result = "$($rows.Count) trusted range(s) are broader than the configured limit. Trusted locations lower sign-in risk and are often excluded from MFA policies; a range covering a cloud provider or ISP block lets anyone renting an address there look like your office.`n`n%TestResult%"
    }

    $md = "`n## Broad trusted ranges`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Location', 'Range', 'Size', 'Limit')
    $md += "`n## Enabled policies that exclude trusted locations`n`n"
    $md += if ($skipPolicies) { ($skipPolicies | ForEach-Object { "- $(Get-SafeMarkdown -Text $_)" }) -join "`n" } else { 'None found.' }
    $md += "`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
