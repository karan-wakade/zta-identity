<#
.SYNOPSIS
    [Custom] AI agents don't hold directory roles or high-risk permissions.
#>
function Test-Assessment-90019 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90019,
        Title = 'AI agents don''t hold directory roles or high-risk permissions',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking agents with privileged access'
    Write-ZtProgress -Activity $activity -Status 'Reading agents'

    $msTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
    $maxLookups = [int](Get-ZtCustomSetting -Name 'AgentPermissionLookupLimit' -Default 2000)
    $riskPatterns = @(Get-ZtCustomSetting -Name 'HighRiskPermissionPatterns' -Default @(Get-ZtCustomHighRiskPermission))
    $approved = @(Get-ZtCustomSetting -Name 'ApprovedPrivilegedAgentIds' -Default @())

    $agents = @{}
    foreach ($a in @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT cast(id as varchar) as id, cast(displayName as varchar) as displayName FROM main."AgentIdentity"')) {
        $agents[[string]$a.id] = [pscustomobject]@{ Name = $a.displayName; Type = 'Agent identity'; Lookup = $true }
    }
    foreach ($a in @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT cast(id as varchar) as id, cast(displayName as varchar) as displayName, cast(appOwnerOrganizationId as varchar) as ownerTenantId FROM main."AgentIdentityBlueprintPrincipal"')) {
        # Microsoft's own blueprints are managed by Microsoft; their app permissions are not reviewed here
        $agents[[string]$a.id] = [pscustomobject]@{ Name = $a.displayName; Type = 'Blueprint'; Lookup = ("$($a.ownerTenantId)" -notin $msTenants) }
    }
    $agentUsersRead = $true
    try {
        foreach ($a in @(Invoke-ZtGraphRequest -RelativeUri 'users/microsoft.graph.agentUser' -Select 'id', 'displayName', 'userPrincipalName' -ApiVersion beta -ErrorAction Stop)) {
            if ($a.id) { $agents[[string]$a.id] = [pscustomobject]@{ Name = $a.displayName; Type = 'Agent user'; Lookup = $false } }
        }
    }
    catch {
        $agentUsersRead = $false
        Write-PSFMessage -Level Warning "Could not list agent users: $_"
    }
    if ($agents.Count -eq 0) {
        if ($agentUsersRead) { Add-ZtTestResultDetail -SkippedBecause NotApplicable; return }
    }

    # Directory roles: active, PIM-eligible, and through role-assignable groups
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(Invoke-DatabaseQuery -Database $Database -Sql 'SELECT principalId, roleDisplayName, privilegeType, isPrivileged FROM vwRole')) {
        $agent = $agents[[string]$r.principalId]
        if (-not $agent) { continue }
        $findings.Add([pscustomobject]@{ Agent = $agent.Name; Type = $agent.Type; ObjectId = [string]$r.principalId; Access = "$($r.roleDisplayName) ($($r.privilegeType))"; Kind = 'Directory role' })
    }

    # Application permissions that Entra doesn't block for agents
    $lookup = @($agents.Keys | Where-Object { $agents[$_].Lookup } | Sort-Object)
    $skippedLookups = [Math]::Max(0, $lookup.Count - $maxLookups)
    $lookup = @($lookup | Select-Object -First $maxLookups)
    $failedLookups = 0
    if ($lookup.Count -gt 0) {
        Write-ZtProgress -Activity $activity -Status "Reading application permissions of $($lookup.Count) agents"
        $graphRoles = @{}
        $graphSp = @(Invoke-ZtGraphRequest -RelativeUri "servicePrincipals(appId='00000003-0000-0000-c000-000000000000')" -Select 'id', 'appRoles' -ApiVersion v1.0 -ErrorAction Stop)[0]
        foreach ($role in @($graphSp.appRoles)) { $graphRoles[[string]$role.id] = $role.value }
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}/appRoleAssignments' -ArgumentList $lookup -Matched -ErrorAction SilentlyContinue) {
            if (-not $r.Success) { $failedLookups++; continue }
            foreach ($assignment in @($r.Result)) {
                if ("$($assignment.resourceId)" -ne "$($graphSp.id)") { continue }
                $value = $graphRoles[[string]$assignment.appRoleId]
                if (-not $value -or -not @($riskPatterns | Where-Object { $value -like $_ }).Count) { continue }
                $agent = $agents[[string]$r.Argument]
                $findings.Add([pscustomobject]@{ Agent = $agent.Name; Type = $agent.Type; ObjectId = [string]$r.Argument; Access = $value; Kind = 'Application permission' })
            }
        }
    }

    $rows = @($findings | Group-Object ObjectId, Kind | ForEach-Object {
        $first = $_.Group[0]
        $ok = $approved -contains $first.ObjectId
        [pscustomobject]@{ Agent = $first.Agent; Type = $first.Type; ObjectId = $first.ObjectId; Kind = $first.Kind; Access = @($_.Group.Access | Sort-Object -Unique); Approved = if ($ok) { 'Yes' } else { '**No**' }; IsApproved = $ok }
    } | Sort-Object IsApproved, Kind, Agent)
    $open = @($rows | Where-Object { -not $_.IsApproved })

    $gaps = @()
    if (-not $agentUsersRead) { $gaps += 'agent user accounts could not be listed' }
    if ($skippedLookups) { $gaps += "$skippedLookups agent(s) were over AgentPermissionLookupLimit" }
    if ($failedLookups) { $gaps += "permissions of $failedLookups agent(s) could not be read" }

    $params = @{ TestId = '90019'; Title = 'AI agents don''t hold directory roles or high-risk permissions' }
    if ($open.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$(@($open.ObjectId | Sort-Object -Unique).Count) agent(s) hold a directory role or a high-risk Microsoft Graph application permission. An agent can be steered by the content it reads, so a prompt injection can turn into admin actions or tenant-wide data access.`n`n%TestResult%"
    }
    elseif ($gaps) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "No unapproved privileged agents were found, but the check is incomplete.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "None of the $($agents.Count) agent object(s) hold unapproved directory roles or high-risk Microsoft Graph application permissions.`n`n%TestResult%"
    }
    $md = "`n## Agents with privileged access`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Agent', 'Type', 'ObjectId', 'Kind', 'Access', 'Approved')
    if ($gaps) { $md += "`nNot covered in this run: $($gaps -join '; ').`n" }
    $md += "`nAdd agents you accept to ``ApprovedPrivilegedAgentIds``. Edit ``HighRiskPermissionPatterns`` to change what counts as high-risk.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
