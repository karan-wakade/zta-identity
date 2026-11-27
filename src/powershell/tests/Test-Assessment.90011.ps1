<#
.SYNOPSIS
    [Custom] Microsoft 365 group creation and guest ownership are restricted.
#>
function Test-Assessment-90011 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'Low',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90011,
        Title = 'Microsoft 365 group creation and guest ownership are restricted',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking Microsoft 365 group settings' -Status 'Getting group settings'

    $settings = @(Invoke-ZtGraphRequest -RelativeUri 'groupSettings' -ApiVersion v1.0)
    $unified = $settings | Where-Object { $_.displayName -eq 'Group.Unified' -or $_.templateId -eq '62375ab9-6b52-47ed-826b-58e47e0e304b' } | Select-Object -First 1

    # Defaults when no Group.Unified setting object exists
    $values = @{ EnableGroupCreation = 'true'; GroupCreationAllowedGroupId = ''; AllowGuestsToBeGroupOwner = 'false'; AllowGuestsToAccessGroups = 'true'; AllowToAddGuests = 'true' }
    if ($unified) {
        foreach ($v in @($unified.values)) { if ($v.name) { $values[$v.name] = "$($v.value)" } }
    }

    $creationOpen = ($values.EnableGroupCreation -eq 'true') -and [string]::IsNullOrEmpty($values.GroupCreationAllowedGroupId)
    $rows = @(
        [pscustomobject]@{ Setting = 'Who can create Microsoft 365 groups'; Value = $(if ($creationOpen) { 'All users' } elseif ($values.GroupCreationAllowedGroupId) { "Members of group $($values.GroupCreationAllowedGroupId)" } else { 'Admins only' }); Status = $(if ($creationOpen) { '**Fail**' } else { 'Pass' }) }
        [pscustomobject]@{ Setting = 'AllowGuestsToBeGroupOwner'; Value = $values.AllowGuestsToBeGroupOwner; Status = $(if ($values.AllowGuestsToBeGroupOwner -eq 'true') { '**Fail**' } else { 'Pass' }) }
        [pscustomobject]@{ Setting = 'AllowToAddGuests'; Value = $values.AllowToAddGuests; Status = 'Info' }
        [pscustomobject]@{ Setting = 'AllowGuestsToAccessGroups'; Value = $values.AllowGuestsToAccessGroups; Status = 'Info' }
    )
    $failed = @($rows | Where-Object Status -eq '**Fail**')

    $params = @{ TestId = '90011'; Title = 'Microsoft 365 group creation and guest ownership are restricted' }
    $params.Status = ($failed.Count -eq 0)
    $params.Result = if ($params.Status) {
        "Group creation is restricted and guests can't own groups.`n`n%TestResult%"
    } else {
        "$($failed.Count) group setting(s) are open. Every Microsoft 365 group comes with a mailbox, SharePoint site and Team that the creator owns; unrestricted creation spreads unreviewed data stores and access.`n`n%TestResult%"
    }
    $md = "`n## Microsoft 365 group settings`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Setting', 'Value', 'Status')
    if (-not $unified) { $md += "`nNo Group.Unified settings object exists, so tenant defaults apply.`n" }
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
