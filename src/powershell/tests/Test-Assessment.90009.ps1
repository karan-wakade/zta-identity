<#
.SYNOPSIS
    [Custom] Conditional Access policies are not left in report-only or disabled.
#>
function Test-Assessment-90009 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce', 'External'),
        TestId = 90009,
        Title = 'Conditional Access policies are not left in report-only or disabled',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    Write-ZtProgress -Activity 'Checking Conditional Access policy state' -Status 'Getting policies'

    $staleDays = [int](Get-ZtCustomSetting -Name 'CaStaleDays' -Default 30)
    $now = [datetime]::UtcNow
    $policies = @(Get-ZtConditionalAccessPolicy)

    $rows = @($policies | Where-Object { $_.state -ne 'enabled' } | ForEach-Object {
        $changed = if ($_.modifiedDateTime) { [datetime]$_.modifiedDateTime } elseif ($_.createdDateTime) { [datetime]$_.createdDateTime } else { $null }
        $age = if ($changed) { [int]($now - $changed.ToUniversalTime()).TotalDays } else { $null }
        [pscustomobject]@{
            Policy          = "[$(Get-SafeMarkdown -Text $_.displayName)](https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/$($_.id))"
            State           = if ($_.state -eq 'enabledForReportingButNotEnforced') { 'Report-only' } else { 'Disabled' }
            MicrosoftManaged = if ($_.displayName -like 'Microsoft-managed*') { 'Yes' } else { '-' }
            LastChanged     = if ($changed) { $changed.ToString('yyyy-MM-dd') } else { '-' }
            DaysSinceChange = $age
            Stale           = ($null -ne $age -and $age -gt $staleDays)
        }
    } | Sort-Object DaysSinceChange -Descending)

    $stale = @($rows | Where-Object Stale)
    $params = @{ TestId = '90009'; Title = 'Conditional Access policies are not left in report-only or disabled' }
    if ($stale.Count -eq 0) {
        $params.Status = $true
        $params.Result = "No report-only or disabled policy has been left unchanged for more than $staleDays days.`n`n%TestResult%"
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($stale.Count) policies have been report-only or disabled for more than $staleDays days. They give no protection; either enforce them or delete them so the policy set reflects what is actually enforced. Microsoft-managed policies left in report-only are a common miss.`n`n%TestResult%"
    }

    $md = "`n## Policies not enforced`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Policy', 'State', 'MicrosoftManaged', 'LastChanged', 'DaysSinceChange')
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
