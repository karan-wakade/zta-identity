<#
.SYNOPSIS
    [Custom] Synchronization blocks soft-match and hard-match takeover of cloud accounts.
#>
function Test-Assessment-90006 {
    [ZtTest(
        Category = 'Hybrid infrastructure',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90006,
        Title = 'Synchronization blocks soft-match and hard-match takeover of cloud accounts',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking directory synchronization features' -Status 'Getting synchronization settings'

    $org = @(Invoke-ZtGraphRequest -RelativeUri 'organization' -Select 'id', 'onPremisesSyncEnabled' -ApiVersion v1.0) | Select-Object -First 1
    $params = @{ TestId = '90006'; Title = 'Synchronization blocks soft-match and hard-match takeover of cloud accounts' }
    if (-not $org.onPremisesSyncEnabled) {
        Add-ZtTestResultDetail @params -SkippedBecause NotApplicable -Result 'Directory synchronization is not enabled for this tenant.'
        return
    }

    $sync = @(Invoke-ZtGraphRequest -RelativeUri 'directory/onPremisesSynchronization' -ApiVersion v1.0) | Select-Object -First 1
    $f = $sync.features

    $checks = @(
        [pscustomobject]@{ Setting = 'blockSoftMatchEnabled'; Expected = $true; Actual = $f.blockSoftMatchEnabled; Why = 'Stops a new on-prem object taking over a cloud account by matching its UPN or SMTP address' }
        [pscustomobject]@{ Setting = 'blockCloudObjectTakeoverThroughHardMatchEnabled'; Expected = $true; Actual = $f.blockCloudObjectTakeoverThroughHardMatchEnabled; Why = 'Stops an on-prem object with a forged ImmutableId taking over a cloud-managed account' }
    )
    $info = @(
        [pscustomobject]@{ Setting = 'passwordSyncEnabled'; Actual = $f.passwordSyncEnabled }
        [pscustomobject]@{ Setting = 'passwordWritebackEnabled'; Actual = $f.passwordWritebackEnabled }
        [pscustomobject]@{ Setting = 'userWritebackEnabled'; Actual = $f.userWritebackEnabled }
        [pscustomobject]@{ Setting = 'synchronizeUpnForManagedUsersEnabled'; Actual = $f.synchronizeUpnForManagedUsersEnabled }
    )

    foreach ($c in $checks) { $c | Add-Member -NotePropertyName Status -NotePropertyValue $(if ($c.Actual -eq $c.Expected) { 'Pass' } else { '**Fail**' }) }
    $failed = @($checks | Where-Object { $_.Actual -ne $_.Expected })

    $params.Status = ($failed.Count -eq 0)
    $params.Result = if ($params.Status) {
        "Soft-match and hard-match takeover protections are on.`n`n%TestResult%"
    } else {
        "$($failed.Count) takeover protection(s) are off. Someone with write access to on-premises AD can then attach an on-prem object to an existing cloud account, including a cloud-only admin, and control its password.`n`n%TestResult%"
    }

    $md = "`n## Takeover protections`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $checks -Column 'Setting', 'Actual', 'Status', 'Why')
    $md += "`n## Other synchronization features (for reference)`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $info -Column 'Setting', 'Actual')
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
