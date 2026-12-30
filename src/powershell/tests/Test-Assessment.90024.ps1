<#
.SYNOPSIS
    [Custom] Admin command-line tools are limited to assigned users.
#>
function Test-Assessment-90024 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90024,
        Title = 'Admin command-line tools are limited to assigned users',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking admin command-line tools'
    Write-ZtProgress -Activity $activity -Status 'Looking up tools'

    $default = @(
        [pscustomobject]@{ Name = 'Microsoft Graph PowerShell'; AppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }
        [pscustomobject]@{ Name = 'Azure CLI'; AppId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46' }
        [pscustomobject]@{ Name = 'Azure PowerShell'; AppId = '1950a258-227b-4e31-a9cf-717495945fc2' }
        [pscustomobject]@{ Name = 'Graph Explorer'; AppId = 'de8bc8b5-d9f9-48b1-a8ad-b748da725064' }
        [pscustomobject]@{ Name = 'Exchange Online PowerShell'; AppId = 'fb78d390-0c51-40cd-8e17-fdbfab77341b' }
        [pscustomobject]@{ Name = 'Teams PowerShell'; AppId = '12128f48-ec9e-42f0-b203-ea49fb6af367' }
        [pscustomobject]@{ Name = 'SharePoint Online PowerShell'; AppId = '9bc3ab49-b65d-410a-85ad-de819febfddc' }
    )
    $tools = @(Get-ZtCustomSetting -Name 'RestrictedCommandLineTools' -Default $default)

    $found = @{}; $failed = @{}
    foreach ($r in Invoke-ZtGraphBatchRequest -Path "servicePrincipals?`$filter=appId eq '{0}'&`$select=id,appId,displayName,accountEnabled,appRoleAssignmentRequired" -ArgumentList @($tools.AppId) -Matched -ErrorAction SilentlyContinue) {
        if (-not $r.Success) { $failed[[string]$r.Argument] = $true; continue }
        $sp = @($r.Result | Where-Object { $_.id })[0]
        if ($sp) { $found[[string]$r.Argument] = $sp }
    }
    $assigned = @{}
    $ids = @($found.Values | Where-Object { $_.appRoleAssignmentRequired } | ForEach-Object { $_.id })
    if ($ids.Count -gt 0) {
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}/appRoleAssignedTo?$top=999' -ArgumentList $ids -Matched -ErrorAction SilentlyContinue) {
            if ($r.Success) {
                $list = @($r.Result | Where-Object { $_.id })
                $assigned[[string]$r.Argument] = "$(@($list | Where-Object principalType -eq 'Group').Count) group(s), $(@($list | Where-Object principalType -eq 'User').Count) user(s)"
            }
        }
    }

    $rows = @($tools | ForEach-Object {
        $sp = $found[[string]$_.AppId]
        $state = if ($failed[[string]$_.AppId]) { 'Could not read' } elseif (-not $sp) { '**Open** (not registered)' } elseif ($sp.accountEnabled -eq $false) { 'Disabled' } elseif ($sp.appRoleAssignmentRequired) { 'Restricted' } else { '**Open**' }
        [pscustomobject]@{
            Tool       = $_.Name
            AppId      = $_.AppId
            Access     = $state
            AssignedTo = if ($sp) { $assigned[[string]$sp.id] } else { $null }
            IsOpen     = $state -like '`*`*Open*'
        }
    })
    $open = @($rows | Where-Object IsOpen)
    $params = @{ TestId = '90024'; Title = 'Admin command-line tools are limited to assigned users' }
    if ($open.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($open.Count) of $($rows.Count) command-line tool(s) can be used by any user in the tenant. After phishing an ordinary account, attackers commonly use these tools to list users, groups and apps, because the traffic looks like normal admin work.`n`n%TestResult%"
    }
    elseif ($failed.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($failed.Count) tool(s) could not be read.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "All $($rows.Count) command-line tool(s) are disabled or limited to assigned users.`n`n%TestResult%"
    }
    $md = "`n## Command-line tools`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Tool', 'AppId', 'Access', 'AssignedTo')
    $md += "`n*Not registered* means no enterprise app exists yet, so there is nothing to restrict until you create it. Restrictions made only through Conditional Access are not detected here. Edit ``RestrictedCommandLineTools`` to change the list.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
