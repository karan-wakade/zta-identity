<#
.SYNOPSIS
    [Custom] Third-party AI apps don't have unapproved access to company data.
#>
function Test-Assessment-90021 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Low',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'High',
        SfiPillar = 'Protect tenants and isolate production systems',
        TenantType = ('Workforce'),
        TestId = 90021,
        Title = 'Third-party AI apps don''t have unapproved access to company data',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking third-party AI apps'
    $patterns = @(Get-ZtCustomSetting -Name 'AiAppNamePrefixes' -Default @('ChatGPT', 'OpenAI', 'Claude', 'Anthropic', 'Gemini', 'Perplexity', 'DeepSeek', 'Mistral', 'Grok', 'Cursor', 'Windsurf', 'Notion', 'Glean', 'Grammarly', 'Jasper', 'Otter', 'Fireflies', 'Read AI', 'read.ai', 'Fathom', 'tl;dv', 'Tactiq', 'Zapier', 'n8n', 'Manus') | Where-Object { $_ })
    $approved = @(Get-ZtCustomSetting -Name 'ApprovedAiAppIds' -Default @())
    $riskPatterns = @(Get-ZtCustomSetting -Name 'HighRiskPermissionPatterns' -Default @(Get-ZtCustomHighRiskPermission))
    $msTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')

    if ($patterns.Count -eq 0) {
        Add-ZtTestResultDetail -SkippedBecause NotApplicable
        return
    }

    # Server-side name filter, so the full list of enterprise apps is never downloaded
    Write-ZtProgress -Activity $activity -Status "Searching for $($patterns.Count) app names"
    $encoded = @($patterns | ForEach-Object { [uri]::EscapeDataString("$_".Replace("'", "''")) })
    $apps = @{}; $failedSearches = 0
    foreach ($r in Invoke-ZtGraphBatchRequest -Path "servicePrincipals?`$filter=startswith(displayName,'{0}')&`$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId,appRoleAssignmentRequired,verifiedPublisher&`$top=100" -ArgumentList $encoded -Matched -ErrorAction SilentlyContinue) {
        if (-not $r.Success) { $failedSearches++; continue }
        foreach ($sp in @($r.Result)) {
            if ($sp.id -and "$($sp.appOwnerOrganizationId)" -notin $msTenants) { $apps[[string]$sp.id] = $sp }
        }
    }

    $scopes = @{}; $userConsents = @{}; $adminConsent = @{}; $failedLookups = 0
    if ($apps.Count -gt 0) {
        Write-ZtProgress -Activity $activity -Status "Reading permissions of $($apps.Count) apps"
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}/oauth2PermissionGrants' -ArgumentList @($apps.Keys) -Matched -ErrorAction SilentlyContinue) {
            if (-not $r.Success) { $failedLookups++; continue }
            $id = [string]$r.Argument
            foreach ($g in @($r.Result)) {
                if (-not $g.id) { continue }
                $scopes[$id] = @($scopes[$id]) + @("$($g.scope)".Trim() -split '\s+')
                if ($g.consentType -eq 'AllPrincipals') { $adminConsent[$id] = $true } else { $userConsents[$id] = 1 + [int]$userConsents[$id] }
            }
        }
        $graphRoles = @{}
        $graphSp = @(Invoke-ZtGraphRequest -RelativeUri "servicePrincipals(appId='00000003-0000-0000-c000-000000000000')" -Select 'id', 'appRoles' -ApiVersion v1.0 -ErrorAction Stop)[0]
        foreach ($role in @($graphSp.appRoles)) { $graphRoles[[string]$role.id] = $role.value }
        foreach ($r in Invoke-ZtGraphBatchRequest -Path 'servicePrincipals/{0}/appRoleAssignments' -ArgumentList @($apps.Keys) -Matched -ErrorAction SilentlyContinue) {
            if (-not $r.Success) { $failedLookups++; continue }
            $id = [string]$r.Argument
            foreach ($a in @($r.Result)) {
                if ("$($a.resourceId)" -ne "$($graphSp.id)") { continue }
                $value = $graphRoles[[string]$a.appRoleId]
                if ($value) { $scopes[$id] = @($scopes[$id]) + @("$value [application]"); $adminConsent[$id] = $true }
            }
        }
    }

    $rows = @($apps.Values | ForEach-Object {
        $id = [string]$_.id
        $sensitive = @($scopes[$id] | Where-Object { $s = "$_" -replace ' \[application\]$', ''; $s -and @($riskPatterns | Where-Object { $s -like $_ }).Count } | Sort-Object -Unique)
        $ok = $approved -contains $_.appId
        [pscustomobject]@{
            App              = $_.displayName
            AppId            = $_.appId
            Publisher        = if ($_.verifiedPublisher.displayName) { $_.verifiedPublisher.displayName } else { 'Not verified' }
            Enabled          = if ($_.accountEnabled -eq $false) { 'No' } else { 'Yes' }
            SensitiveAccess  = $sensitive
            AdminConsent     = if ($adminConsent[$id]) { 'Yes' } else { 'No' }
            UserConsents     = [int]$userConsents[$id]
            LimitedToAssigned = if ($_.appRoleAssignmentRequired) { 'Yes' } else { 'No' }
            Approved         = if ($ok) { 'Yes' } else { '**No**' }
            IsApproved       = $ok
            SensitiveCount   = $sensitive.Count
        }
    } | Sort-Object IsApproved, @{ Expression = 'SensitiveCount'; Descending = $true }, App)

    $open = @($rows | Where-Object { -not $_.IsApproved -and $_.Enabled -eq 'Yes' })
    $openSensitive = @($open | Where-Object { $_.SensitiveCount -gt 0 })
    $incomplete = ($failedSearches + $failedLookups) -gt 0
    $params = @{ TestId = '90021'; Title = 'Third-party AI apps don''t have unapproved access to company data' }
    if ($openSensitive.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($openSensitive.Count) unapproved AI app(s) can read or change mail, files, chats or directory data. Whatever they read is processed outside your tenant.`n`n%TestResult%"
    }
    elseif ($open.Count -gt 0 -or $incomplete) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = if ($open.Count -gt 0) { "$($open.Count) AI app(s) are enabled without approval. None have sensitive permissions that this run could see.`n`n%TestResult%" } else { "No unapproved AI apps were found, but some lookups failed, so the check is incomplete.`n`n%TestResult%" }
    }
    else {
        $params.Status = $true
        $params.Result = "No unapproved AI apps matching the configured names are enabled in this tenant.`n`n%TestResult%"
    }
    $md = "`n## Third-party AI apps`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'App', 'AppId', 'Publisher', 'Enabled', 'SensitiveAccess', 'AdminConsent', 'UserConsents', 'LimitedToAssigned', 'Approved')
    if ($incomplete) { $md += "`n$failedSearches name search(es) and $failedLookups permission lookup(s) failed.`n" }
    $md += "`nApps are matched by the start of their display name (``AiAppNamePrefixes``), so renamed or unlisted apps are missed and an unrelated app with a similar name can appear. Add accepted apps to ``ApprovedAiAppIds``.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
