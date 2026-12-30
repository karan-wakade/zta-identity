<#
.SYNOPSIS
    [Custom] Agent blueprints don't use client secrets or certificates.
#>
function Test-Assessment-90017 {
    [ZtTest(
        Category = 'Agent security',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'AI',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90017,
        Title = 'Agent blueprints don''t use client secrets or certificates',
        UserImpact = 'Low'
    )]
    [CmdletBinding()]
    param(
        $Database
    )

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    Write-ZtProgress -Activity 'Checking agent blueprint credentials' -Status 'Reading blueprints'

    $sql = @"
SELECT cast(id as varchar) as id, cast(appId as varchar) as appId, cast(displayName as varchar) as displayName,
    cast(to_json(passwordCredentials) as varchar) as secretsJson, cast(to_json(keyCredentials) as varchar) as certsJson
FROM main."AgentIdentityBlueprint"
"@
    $blueprints = @(Invoke-DatabaseQuery -Database $Database -Sql $sql)
    if ($blueprints.Count -eq 0) {
        Add-ZtTestResultDetail -SkippedBecause NotApplicable
        return
    }

    $now = (Get-Date).ToUniversalTime()
    $rows = @(foreach ($b in $blueprints) {
        $active = @{}
        foreach ($kind in 'secretsJson', 'certsJson') {
            $raw = "$($b.$kind)"
            $items = if ($raw -and $raw -ne 'null') { @($raw | ConvertFrom-Json) } else { @() }
            $active[$kind] = @($items | Where-Object { $_ -and (-not $_.endDateTime -or ([datetime]$_.endDateTime).ToUniversalTime() -gt $now) })
        }
        $all = @($active.secretsJson) + @($active.certsJson)
        if ($all.Count -eq 0) { continue }
        $latest = $all | ForEach-Object { if ($_.endDateTime) { ([datetime]$_.endDateTime).ToUniversalTime() } } | Sort-Object -Descending | Select-Object -First 1
        [pscustomobject]@{
            Blueprint     = $b.displayName
            AppId         = $b.appId
            Secrets       = $active.secretsJson.Count
            Certificates  = $active.certsJson.Count
            LatestExpiry  = if ($latest) { $latest.ToString('yyyy-MM-dd') } else { $null }
        }
    })

    $withSecrets = @($rows | Where-Object { $_.Secrets -gt 0 })
    $params = @{ TestId = '90017'; Title = 'Agent blueprints don''t use client secrets or certificates' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = "None of the $($blueprints.Count) agent blueprint(s) registered in this tenant have an active client secret or certificate."
    }
    elseif ($withSecrets.Count -gt 0) {
        $params.Status = $false
        $params.Result = "$($withSecrets.Count) of $($blueprints.Count) agent blueprint(s) have an active client secret. Anyone holding that secret can get tokens for every agent identity created from the blueprint.`n`n%TestResult%"
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($rows.Count) of $($blueprints.Count) agent blueprint(s) use certificates. That is better than a secret, but a managed identity as a federated credential leaves nothing to steal.`n`n%TestResult%"
    }
    $md = "`n## Agent blueprints with active credentials`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Blueprint', 'AppId', 'Secrets', 'Certificates', 'LatestExpiry')
    $md += "`nExpired credentials are not counted. Blueprints owned by another organization are not listed, because their credentials live in that organization's tenant (see 90020).`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
