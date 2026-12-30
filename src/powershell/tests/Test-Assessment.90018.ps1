<#
.SYNOPSIS
    [Custom] Agent blueprints don't pass all permissions on to their agents.
#>
function Test-Assessment-90018 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90018,
        Title = 'Agent blueprints don''t pass all permissions on to their agents',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking agent blueprint permission inheritance'
    Write-ZtProgress -Activity $activity -Status 'Reading blueprints'

    $blueprints = @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT cast(id as varchar) as id, cast(appId as varchar) as appId, cast(displayName as varchar) as displayName FROM main."AgentIdentityBlueprint"')
    if ($blueprints.Count -eq 0) {
        Add-ZtTestResultDetail -SkippedBecause NotApplicable
        return
    }
    $byId = @{}; foreach ($b in $blueprints) { $byId[[string]$b.id] = $b }

    Write-ZtProgress -Activity $activity -Status "Reading inheritable permissions of $($blueprints.Count) blueprints"
    $responses = @(Invoke-ZtGraphBatchRequest -Path 'applications/{0}/microsoft.graph.agentIdentityBlueprint/inheritablePermissions' -ArgumentList @($byId.Keys) -ApiVersion beta -Matched -ErrorAction SilentlyContinue)
    $read = @($responses | Where-Object Success)
    $unreadCount = $blueprints.Count - $read.Count

    $found = @(foreach ($r in $read) {
        foreach ($p in @($r.Result)) {
            if (-not $p.resourceAppId) { continue }
            if ($p.inheritableScopes.kind -eq 'allAllowed' -or $p.inheritableScopes.'@odata.type' -like '*allAllowedScopes') {
                [pscustomobject]@{ BlueprintId = [string]$r.Argument; ResourceAppId = [string]$p.resourceAppId }
            }
        }
    })

    # Resolve API names, and the delegated permissions the children actually receive today
    $apiNames = @{}; $granted = @{}
    if ($found.Count -gt 0) {
        foreach ($r in Invoke-ZtGraphBatchRequest -Path "servicePrincipals(appId='{0}')?`$select=id,displayName" -ArgumentList @($found.ResourceAppId | Sort-Object -Unique) -Matched -ErrorAction SilentlyContinue) {
            if ($r.Success) { $apiNames[[string]$r.Argument] = @($r.Result)[0] }
        }
        $principals = @{}
        foreach ($p in @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT cast(id as varchar) as id, cast(appId as varchar) as appId FROM main."AgentIdentityBlueprintPrincipal"')) { $principals[[string]$p.appId] = [string]$p.id }
        $spIds = @($found.BlueprintId | Sort-Object -Unique | ForEach-Object { $principals[[string]$byId[$_].appId] } | Where-Object { $_ })
        if ($spIds.Count -gt 0) {
            foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}/oauth2PermissionGrants' -ArgumentList $spIds -Matched -ErrorAction SilentlyContinue) {
                if ($r.Success) { foreach ($g in @($r.Result)) { if ($g.scope) { $granted["$($r.Argument)|$($g.resourceId)"] = @($granted["$($r.Argument)|$($g.resourceId)"]) + @("$($g.scope)".Trim() -split '\s+') } } }
            }
        }
    }

    $rows = @($found | ForEach-Object {
        $b = $byId[$_.BlueprintId]; $api = $apiNames[$_.ResourceAppId]
        [pscustomobject]@{
            Blueprint          = $b.displayName
            AppId              = $b.appId
            Api                = if ($api.displayName) { $api.displayName } else { $_.ResourceAppId }
            InheritedToday     = @($granted["$($principals[[string]$b.appId])|$($api.id)"] | Where-Object { $_ } | Sort-Object -Unique)
        }
    } | Sort-Object Blueprint, Api)

    $params = @{ TestId = '90018'; Title = 'Agent blueprints don''t pass all permissions on to their agents' }
    if ($rows.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$(@($rows.AppId | Sort-Object -Unique).Count) blueprint(s) let their agents inherit every delegated permission granted for an API. Any permission later consented on the blueprint reaches all of its agents automatically, and it isn't shown on the agent identity itself.`n`n%TestResult%"
    }
    elseif ($unreadCount -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "Could not read the inheritance settings of $unreadCount of $($blueprints.Count) blueprint(s). Microsoft documents **Agent ID Administrator** as the least-privileged role for this call unless you own the blueprint. Activate it for the run if Global Reader isn't enough.`n"
    }
    else {
        $params.Status = $true
        $params.Result = "None of the $($blueprints.Count) blueprint(s) let agents inherit all permissions of an API."
    }
    $md = "`n## Blueprints that pass on all permissions`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Blueprint', 'AppId', 'Api', 'InheritedToday')
    if ($unreadCount -gt 0) { $md += "`n$unreadCount blueprint(s) could not be read and may be missing from this list.`n" }
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
