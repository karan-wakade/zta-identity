<#
.SYNOPSIS
    [Custom] MCP clients connected to the Microsoft MCP Server for Enterprise are approved.
#>
function Test-Assessment-90023 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90023,
        Title = 'MCP clients connected to the Microsoft MCP Server for Enterprise are approved',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking MCP clients' -Status 'Looking up the MCP server'

    $serverAppId = 'e8c77dc2-69b3-43f4-bc51-3213c9d915b4'
    $approved = @(Get-ZtCustomSetting -Name 'ApprovedMcpClientAppIds' -Default @())
    $params = @{ TestId = '90023'; Title = 'MCP clients connected to the Microsoft MCP Server for Enterprise are approved' }

    $server = @(Invoke-ZtGraphRequest -RelativeUri 'servicePrincipals' -Filter "appId eq '$serverAppId'" -Select 'id', 'appId', 'displayName', 'accountEnabled' -ApiVersion v1.0 -ErrorAction Stop | Where-Object { $_.id })[0]
    if (-not $server) {
        $params.Status = $true
        $params.Result = 'The Microsoft MCP Server for Enterprise is not registered in this tenant.'
        Add-ZtTestResultDetail @params
        return
    }

    $grants = @(Invoke-ZtGraphRequest -RelativeUri 'oauth2PermissionGrants' -Filter "resourceId eq '$($server.id)'" -ApiVersion v1.0 -ErrorAction Stop | Where-Object { $_.clientId })
    $clients = @{}
    if ($grants.Count -gt 0) {
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}?$select=id,appId,displayName,appRoleAssignmentRequired,accountEnabled' -ArgumentList @($grants.clientId | Sort-Object -Unique) -Matched -ErrorAction SilentlyContinue) {
            if ($r.Success) { $clients[[string]$r.Argument] = @($r.Result)[0] }
        }
    }
    $rows = @($grants | Group-Object clientId | ForEach-Object {
        $c = $clients[[string]$_.Name]
        $ok = $c.appId -and $approved -contains $c.appId
        $tenantWide = @($_.Group | Where-Object consentType -eq 'AllPrincipals').Count -gt 0
        [pscustomobject]@{
            Client            = if ($c.displayName) { $c.displayName } else { $_.Name }
            AppId             = $c.appId
            Permissions       = @($_.Group | ForEach-Object { "$($_.scope)".Trim() -split '\s+' } | Where-Object { $_ } | Sort-Object -Unique)
            ConsentedFor      = if ($tenantWide) { 'All users' } else { "$($_.Count) user(s)" }
            LimitedToAssigned = if ($c.appRoleAssignmentRequired) { 'Yes' } else { 'No' }
            Approved          = if ($ok) { 'Yes' } else { '**No**' }
            IsApproved        = [bool]$ok
        }
    } | Sort-Object IsApproved, Client)

    $open = @($rows | Where-Object { -not $_.IsApproved })
    $unrestricted = @($open | Where-Object { $_.ConsentedFor -eq 'All users' -and $_.LimitedToAssigned -eq 'No' })
    if ($unrestricted.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($unrestricted.Count) unapproved MCP client(s) can read directory data for any user who signs in. The AI model behind the client receives whatever the user's role can read.`n`n%TestResult%"
    }
    elseif ($open.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($open.Count) MCP client(s) have permissions on the server but aren't on your approved list.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "No unapproved MCP clients have permissions on the Microsoft MCP Server for Enterprise.`n`n%TestResult%"
    }
    $md = "`n## MCP clients`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Client', 'AppId', 'Permissions', 'ConsentedFor', 'LimitedToAssigned', 'Approved')
    $md += "`nMicrosoft has deprecated this server in favour of the MCP Server for IT Admins. Clients of the newer server hold ``MCP.Server.Access`` on Microsoft Graph and are **not** listed here, unless 90021 finds the client by name.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
