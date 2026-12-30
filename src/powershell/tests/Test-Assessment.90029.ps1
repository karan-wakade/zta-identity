<#
.SYNOPSIS
    [Custom] Admins are limited to device-bound passkeys.
#>
function Test-Assessment-90029 {
    [ZtTest(
        Category = 'Credential management',
        ImplementationCost = 'Medium',
        MinimumLicense = ('Free'),
        Pillar = 'Identity',
        RiskLevel = 'Medium',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90029,
        Title = 'Admins are limited to device-bound passkeys',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    $activity = 'Checking passkey profiles'
    Write-ZtProgress -Activity $activity -Status 'Getting passkey settings'

    $fido = @(Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2' -ApiVersion beta -ErrorAction Stop)[0]
    $params = @{ TestId = '90029'; Title = 'Admins are limited to device-bound passkeys' }
    $profiles = @($fido.passkeyProfiles | Where-Object { $_.id })
    if ($fido.state -ne 'enabled') {
        $params.Status = $true
        $params.Result = 'Passkeys (FIDO2) are not enabled in this tenant, so synced passkeys cannot be registered. See 21839 for enabling them.'
        Add-ZtTestResultDetail @params
        return
    }
    if ($profiles.Count -eq 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = 'Passkeys are enabled but no passkey profiles were returned, so the allowed passkey types could not be checked. Review **Authentication methods > Passkey (FIDO2)** in the Entra admin center.'
        Add-ZtTestResultDetail @params
        return
    }

    $byId = @{}; foreach ($p in $profiles) { $byId[[string]$p.id] = $p }
    $targets = @($fido.includeTargets | Where-Object { $_.id })
    $groups = Resolve-ZtCustomDirectoryObject -Id @($targets.id) -Type 'group'
    $rows = @(foreach ($t in $targets) {
        $ids = @($t.allowedPasskeyProfiles | Where-Object { $_ })
        if (-not $ids.Count -and $fido.defaultPasskeyProfile) { $ids = @($fido.defaultPasskeyProfile) }
        foreach ($id in $ids) {
            $p = $byId[[string]$id]
            if (-not $p) { continue }
            $g = $groups[[string]$t.id]
            $types = @($p.passkeyTypes | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            [pscustomobject]@{
                AppliesTo    = if ($t.id -eq 'all_users') { 'All users' } elseif ($g.displayName) { $g.displayName } else { $t.id }
                Profile      = $p.name
                PasskeyTypes = $types
                Attestation  = if ($p.attestationEnforcement -eq 'disabled') { 'Not enforced' } else { 'At registration' }
                KeyList      = if ($p.keyRestrictions.isEnforced) { "$($p.keyRestrictions.enforcementType) $(@($p.keyRestrictions.aaGuids | Where-Object { $_ }).Count) model(s)" } else { 'No restriction' }
                Synced       = $types -contains 'synced'
                AdminGroup   = [bool]$g.isAssignableToRole
                Everyone     = $t.id -eq 'all_users'
            }
        }
    })

    # An admin policy whose authentication strength pins passkey models (AAGUIDs) or leaves passkeys out overrides the profile
    $strengths = @{}
    foreach ($s in @(Invoke-ZtGraphRequest -RelativeUri 'policies/authenticationStrengthPolicies' -ApiVersion v1.0 -ErrorAction Stop)) { if ($s.id) { $strengths[[string]$s.id] = $s } }
    $globalAdmin = '62e90394-69f5-4237-9190-012177145e10'
    $guard = @(Get-ZtConditionalAccessPolicy | Where-Object {
        if ($_.state -ne 'enabled' -or @($_.conditions.users.includeRoles) -notcontains $globalAdmin -or @($_.conditions.applications.includeApplications) -notcontains 'All') { return $false }
        $s = $strengths["$($_.grantControls.authenticationStrength.id)"]
        if (-not $s) { return $false }
        $allowsFido = @($s.allowedCombinations) -contains 'fido2'
        $pinned = @($s.combinationConfigurations | Where-Object { @($_.appliesToCombinations) -contains 'fido2' -and @($_.allowedAAGUIDs | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
        (-not $allowsFido) -or $pinned
    })

    $syncedAdmin = @($rows | Where-Object { $_.Synced -and $_.AdminGroup })
    $syncedAll = @($rows | Where-Object { $_.Synced -and $_.Everyone })
    $syncedOther = @($rows | Where-Object { $_.Synced -and -not $_.AdminGroup -and -not $_.Everyone })
    if ($guard.Count -gt 0) {
        $params.Status = $true
        $params.Result = "An enabled policy for admins limits which passkeys they can sign in with: $(($guard | ForEach-Object { Get-SafeMarkdown -Text $_.displayName }) -join ', '). Check that it covers all of your admin roles.`n`n%TestResult%"
    }
    elseif ($syncedAdmin.Count -gt 0 -or $syncedAll.Count -gt 0) {
        $params.Status = $false
        $params.Result = "Admins can register synced passkeys, and no admin policy limits which passkeys they sign in with. A synced passkey is copied to a personal cloud account, so taking over that account can give an attacker admin sign-in that still counts as phishing-resistant.`n`n%TestResult%"
    }
    elseif ($syncedOther.Count -gt 0) {
        $params.Status = $false
        $params.CustomStatus = 'Investigate'
        $params.Result = "$($syncedOther.Count) group(s) can register synced passkeys. Confirm that none of them include admins.`n`n%TestResult%"
    }
    else {
        $params.Status = $true
        $params.Result = "No passkey profile in use allows synced passkeys.`n`n%TestResult%"
    }
    $md = "`n## Passkey profiles in use`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'AppliesTo', 'Profile', 'PasskeyTypes', 'Attestation', 'KeyList')
    $params.Result = $params.Result.Replace('%TestResult%', $md)
    Add-ZtTestResultDetail @params
}
