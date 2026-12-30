<#
.SYNOPSIS
    [Custom] Named locations are used by a Conditional Access policy.
#>
function Test-Assessment-90030 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'Low',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90030,
        Title = 'Named locations are used by a Conditional Access policy',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    Write-ZtProgress -Activity 'Checking for unused named locations' -Status 'Getting named locations'

    $locations = @(Invoke-ZtGraphRequest -RelativeUri 'identity/conditionalAccess/namedLocations' -ApiVersion v1.0 -ErrorAction Stop | Where-Object { $_.id })
    $policies = @(Get-ZtConditionalAccessPolicy)
    $enabledIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $otherIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $allTrustedUsed = $false
    foreach ($p in $policies) {
        foreach ($id in @($p.conditions.locations.includeLocations) + @($p.conditions.locations.excludeLocations)) {
            if (-not $id) { continue }
            if ($p.state -eq 'enabled') { $null = $enabledIds.Add([string]$id); if ($id -eq 'AllTrusted') { $allTrustedUsed = $true } }
            else { $null = $otherIds.Add([string]$id) }
        }
    }

    $rows = @($locations | ForEach-Object {
        if ($enabledIds.Contains([string]$_.id) -or ($_.isTrusted -and $allTrustedUsed)) { return }
        $isIp = $_.'@odata.type' -eq '#microsoft.graph.ipNamedLocation'
        [pscustomobject]@{
            Location     = $_.displayName
            Type         = if ($isIp) { 'IP ranges' } else { 'Countries' }
            Entries      = if ($isIp) { @($_.ipRanges | Where-Object { $_ }).Count } else { @($_.countriesAndRegions | Where-Object { $_ }).Count }
            Trusted      = if ($_.isTrusted) { '**Yes**' } else { 'No' }
            LastModified = if ($_.modifiedDateTime) { ([datetime]$_.modifiedDateTime).ToString('yyyy-MM-dd') } else { $null }
            Usage        = if ($otherIds.Contains([string]$_.id) -or ($_.isTrusted -and $otherIds.Contains('AllTrusted'))) { 'Only in report-only or disabled policies' } else { 'Not used' }
            IsTrusted    = [bool]$_.isTrusted
        }
    } | Sort-Object @{ Expression = 'IsTrusted'; Descending = $true }, Location)

    $params = @{ TestId = '90030'; Title = 'Named locations are used by a Conditional Access policy' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = "All $($locations.Count) named location(s) are used by an enabled policy."
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($rows.Count) of $($locations.Count) named location(s) aren't used by any enabled policy. $(@($rows | Where-Object IsTrusted).Count) of them are marked trusted, which still lowers the sign-in risk score for those addresses.`n`n%TestResult%"
    }
    $md = "`n## Named locations without an enabled policy`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Location', 'Type', 'Entries', 'Trusted', 'LastModified', 'Usage')
    $md += "`nThis shows whether a location is referenced, not whether its IP ranges are still in use. Finding stale ranges needs sign-in logs.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
