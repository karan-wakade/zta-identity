<#
.SYNOPSIS
    [Custom] Recurring access reviews cover privileged roles and guest users.
#>
function Test-Assessment-90016 {
    [ZtTest(
        Category = 'Identity governance',
        ImplementationCost = 'Medium',
        MinimumLicense = ('P2'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90016,
        Title = 'Recurring access reviews cover privileged roles and guest users',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP2)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP2
        return
    }
    Write-ZtProgress -Activity 'Checking access reviews' -Status 'Getting access review definitions'

    $definitions = @(Invoke-ZtGraphRequest -RelativeUri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0)
    $active = @($definitions | Where-Object { $_.status -notin 'Completed', 'Cancelled' -or $_.settings.recurrence })

    $classify = {
        param($d)
        $text = (@($d.scope, $d.instanceEnumerationScope) | ConvertTo-Json -Depth 10 -Compress)
        $kinds = @()
        if ($text -match 'roleManagement/directory/role(Assignment|Eligibility)ScheduleInstances|roleManagement/directory/roleAssignments') { $kinds += 'Privileged roles' }
        if ($text -match "userType eq 'Guest'|userType eq \\u0027Guest\\u0027|GuestsOrExternalUsers") { $kinds += 'Guests' }
        $kinds
    }

    $rows = @(foreach ($d in $active) {
        $kinds = @(& $classify $d)
        if ($kinds.Count -eq 0) { continue }
        [pscustomobject]@{
            Review     = $d.displayName
            Covers     = $kinds
            Status     = $d.status
            Recurrence = if ($d.settings.recurrence.pattern.type) { "$($d.settings.recurrence.pattern.type) / $($d.settings.recurrence.pattern.interval)" } else { 'One-time' }
            Recurring  = [bool]$d.settings.recurrence.pattern.type
        }
    })

    $roleReviews = @($rows | Where-Object { $_.Covers -contains 'Privileged roles' -and $_.Recurring })
    $guestReviews = @($rows | Where-Object { $_.Covers -contains 'Guests' -and $_.Recurring })
    $missing = @()
    if ($roleReviews.Count -eq 0) { $missing += 'privileged role assignments' }
    if ($guestReviews.Count -eq 0) { $missing += 'guest users' }

    $params = @{ TestId = '90016'; Title = 'Recurring access reviews cover privileged roles and guest users' }
    $params.Status = ($missing.Count -eq 0)
    $params.Result = if ($params.Status) {
        "Recurring access reviews exist for privileged roles ($($roleReviews.Count)) and guests ($($guestReviews.Count)).`n`n%TestResult%"
    } else {
        "No recurring access review was found for: $($missing -join ' and '). Without them, standing role eligibility and guest access accumulate long after they are needed.`n`n%TestResult%"
    }
    $md = "`n## Relevant access reviews`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Review', 'Covers', 'Status', 'Recurrence')
    $md += "`nReviews are matched on their scope query; reviews of groups that contain guests are only matched if their scope filters on guest users.`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
