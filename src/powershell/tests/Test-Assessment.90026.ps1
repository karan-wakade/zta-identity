<#
.SYNOPSIS
    [Custom] Trusted networks don't remove MFA requirements.
#>
function Test-Assessment-90026 {
    [ZtTest(
        Category = 'Access control',
        ImplementationCost = 'Medium',
        MinimumLicense = ('P1'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90026,
        Title = 'Trusted networks don''t remove MFA requirements',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP1)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP1
        return
    }
    Write-ZtProgress -Activity 'Checking location-based MFA exceptions' -Status 'Getting policies'

    $accepted = @(Get-ZtCustomSetting -Name 'AcceptedLocationExceptionPolicyIds' -Default @())
    $names = @{ AllTrusted = 'All trusted locations'; '00000000-0000-0000-0000-000000000000' = 'MFA trusted IPs' }
    foreach ($l in @(Invoke-ZtGraphRequest -RelativeUri 'identity/conditionalAccess/namedLocations' -ApiVersion v1.0 -ErrorAction Stop)) { if ($l.id) { $names[[string]$l.id] = $l.displayName } }

    $mfaPolicies = @(Get-ZtConditionalAccessPolicy | Where-Object {
        $_.state -eq 'enabled' -and (@($_.grantControls.builtInControls) -contains 'mfa' -or $_.grantControls.authenticationStrength.id)
    })
    $rows = @(foreach ($p in $mfaPolicies) {
        $excluded = @($p.conditions.locations.excludeLocations | Where-Object { $_ })
        if ($excluded.Count -eq 0) { continue }
        $roles = @($p.conditions.users.includeRoles | Where-Object { $_ })
        $ok = $accepted -contains $p.id
        [pscustomobject]@{
            Policy            = $p.displayName
            PolicyId          = $p.id
            AppliesTo         = if ($roles.Count) { "$($roles.Count) admin role(s)" } elseif (@($p.conditions.users.includeUsers) -contains 'All') { 'All users' } else { 'Selected users or groups' }
            ExcludedLocations = @($excluded | ForEach-Object { if ($names[[string]$_]) { $names[[string]$_] } else { $_ } })
            Accepted          = if ($ok) { 'Yes' } else { '**No**' }
            IsAccepted        = $ok
            IsAdmin           = $roles.Count -gt 0
        }
    })

    # A policy that asks everyone for MFA on every app, from everywhere, makes the exceptions harmless
    $baseline = @($mfaPolicies | Where-Object {
        @($_.conditions.users.includeUsers) -contains 'All' -and @($_.conditions.applications.includeApplications) -contains 'All' -and
        @($_.conditions.locations.excludeLocations | Where-Object { $_ }).Count -eq 0 -and
        (@($_.conditions.locations.includeLocations | Where-Object { $_ }).Count -eq 0 -or @($_.conditions.locations.includeLocations) -contains 'All') -and
        -not @($_.conditions.signInRiskLevels | Where-Object { $_ }).Count -and -not @($_.conditions.userRiskLevels | Where-Object { $_ }).Count -and
        -not @($_.conditions.platforms.includePlatforms | Where-Object { $_ -and $_ -ne 'all' }).Count -and
        -not $_.conditions.devices.deviceFilter -and
        -not @($_.conditions.clientAppTypes | Where-Object { $_ -and $_ -ne 'all' }).Count -and
        ($_.grantControls.operator -ne 'OR' -or (@($_.grantControls.builtInControls | Where-Object { $_ }).Count + [int][bool]$_.grantControls.authenticationStrength.id) -le 1)
    })

    $open = @($rows | Where-Object { -not $_.IsAccepted })
    $params = @{ TestId = '90026'; Title = 'Trusted networks don''t remove MFA requirements' }
    if ($rows.Count -eq 0) {
        $params.Status = $true
        $params.Result = 'No enabled policy that requires MFA excludes a network location.'
    }
    elseif ($baseline.Count -gt 0 -or $open.Count -eq 0) {
        $params.Status = $true
        $params.Result = if ($baseline.Count -gt 0) { "Some MFA policies exclude locations, but another enabled policy requires MFA for all users and apps from every location: $(($baseline | ForEach-Object { Get-SafeMarkdown -Text $_.displayName }) -join ', '). Check who that policy excludes.`n`n%TestResult%" } else { "All location exceptions in MFA policies are on your accepted list.`n`n%TestResult%" }
    }
    elseif (@($open | Where-Object IsAdmin).Count -gt 0) {
        $params.Status = $false
        $params.Result = "$(@($open | Where-Object IsAdmin).Count) MFA policy(ies) for admin roles don't apply on excluded networks. An attacker on the office network, VPN or a shared exit IP needs only a password there.`n`n%TestResult%"
    }
    else {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($open.Count) MFA policy(ies) don't apply on excluded networks. Confirm that each exception is still needed and that something else protects sign-ins from there.`n`n%TestResult%"
    }
    $md = "`n## MFA policies with location exceptions`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Policy', 'PolicyId', 'AppliesTo', 'ExcludedLocations', 'Accepted')
    $md += "`nAdd exceptions you accept to ``AcceptedLocationExceptionPolicyIds``. See 90014 for how broad the trusted ranges are.`n"
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
