<#
.SYNOPSIS
    [Custom] PIM activation settings for tier-0 roles require MFA, short durations and approval.
#>
function Test-Assessment-90013 {
    [ZtTest(
        Category = 'Privileged access',
        ImplementationCost = 'Low',
        MinimumLicense = ('P2'),
        Pillar = 'Identity',
        RiskLevel = 'High',
        SfiPillar = 'Protect identities and secrets',
        TenantType = ('Workforce'),
        TestId = 90013,
        Title = 'PIM activation settings for tier-0 roles require MFA, short durations and approval',
        UserImpact = 'Medium'
    )]
    [CmdletBinding()]
    param()

    Write-PSFMessage '🟦 Start' -Tag Test -Level VeryVerbose
    if (-not (Get-ZtLicense EntraIDP2)) {
        Add-ZtTestResultDetail -SkippedBecause NotLicensedEntraIDP2
        return
    }
    $activity = 'Checking PIM settings for tier-0 roles'

    $defaultTier0 = @(
        '62e90394-69f5-4237-9190-012177145e10' # Global Administrator
        'e8611ab8-c189-46e8-94e1-60213ab1f814' # Privileged Role Administrator
        '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' # Privileged Authentication Administrator
        '194ae4cb-b126-40b2-bd5b-6091b380977d' # Security Administrator
        'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' # Conditional Access Administrator
        '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' # Application Administrator
        '158c047a-c907-4556-b7ef-446551a6b5f7' # Cloud Application Administrator
        '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2' # Hybrid Identity Administrator
        '0526716b-113d-4c15-b2c8-68e3c22b9f80' # Authentication Policy Administrator
        'fe930be7-5e62-47db-91af-98c3a49a38b1' # User Administrator
    )
    $roleIds = @(Get-ZtCustomSetting -Name 'Tier0RoleTemplateIds' -Default $defaultTier0)
    $approvalRoles = @(Get-ZtCustomSetting -Name 'PimApprovalRequiredRoleTemplateIds' -Default @('62e90394-69f5-4237-9190-012177145e10', 'e8611ab8-c189-46e8-94e1-60213ab1f814', '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'))
    $maxHours = [double](Get-ZtCustomSetting -Name 'PimMaxActivationHours' -Default 8)

    $names = @{}
    foreach ($rd in @(Invoke-ZtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Select 'id', 'templateId', 'displayName' -ApiVersion v1.0)) {
        $names[[string]$rd.templateId] = $rd.displayName
    }

    $rows = @(foreach ($roleId in $roleIds) {
        $roleName = if ($names[$roleId]) { $names[$roleId] } else { $roleId }
        Write-ZtProgress -Activity $activity -Status $roleName
        $assignment = @(Invoke-ZtGraphRequest -RelativeUri 'policies/roleManagementPolicyAssignments' -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$roleId'" -ApiVersion beta) | Select-Object -First 1
        if (-not $assignment.policyId) {
            [pscustomobject]@{ Role = $roleName; MfaOrAuthContext = '?'; MaxActivation = '?'; Justification = '?'; Approval = '?'; EligibleExpires = '?'; Status = 'Not found'; Failed = $false }
            continue
        }
        $rules = @(Invoke-ZtGraphRequest -RelativeUri "policies/roleManagementPolicies/$($assignment.policyId)/rules" -ApiVersion beta)
        $rule = @{}; foreach ($r in $rules) { $rule[$r.id] = $r }

        $enabledRules = @($rule['Enablement_EndUser_Assignment'].enabledRules)
        $authContext = [bool]$rule['AuthenticationContext_EndUser_Assignment'].isEnabled
        $mfa = ($enabledRules -contains 'MultiFactorAuthentication') -or $authContext
        $justification = $enabledRules -contains 'Justification'

        $durationText = $rule['Expiration_EndUser_Assignment'].maximumDuration
        $hours = $null
        if ($durationText) { try { $hours = [System.Xml.XmlConvert]::ToTimeSpan($durationText).TotalHours } catch { } }

        $approval = [bool]$rule['Approval_EndUser_Assignment'].setting.isApprovalRequired
        $needsApproval = $approvalRoles -contains $roleId
        $eligibleExpires = [bool]$rule['Expiration_Admin_Eligibility'].isExpirationRequired

        $problems = @()
        if (-not $mfa) { $problems += 'no MFA/auth context' }
        if ($null -ne $hours -and $hours -gt $maxHours) { $problems += "activation > ${maxHours}h" }
        if ($needsApproval -and -not $approval) { $problems += 'no approval' }

        [pscustomobject]@{
            Role             = $roleName
            MfaOrAuthContext = if ($authContext) { 'Auth context' } elseif ($mfa) { 'MFA' } else { '**None**' }
            MaxActivation    = if ($null -ne $hours) { "$($hours)h" } else { $durationText }
            Justification    = if ($justification) { 'Yes' } else { 'No' }
            Approval         = if ($approval) { 'Yes' } elseif ($needsApproval) { '**No**' } else { 'No' }
            EligibleExpires  = if ($eligibleExpires) { 'Yes' } else { 'No' }
            Status           = if ($problems) { "**Fail**: $($problems -join ', ')" } else { 'Pass' }
            Failed           = [bool]$problems
        }
    })

    $failed = @($rows | Where-Object Failed)
    $params = @{ TestId = '90013'; Title = 'PIM activation settings for tier-0 roles require MFA, short durations and approval' }
    $params.Status = ($failed.Count -eq 0)
    $params.Result = if ($params.Status) {
        "All $($rows.Count) tier-0 roles require MFA or an authentication context on activation, cap activation at $maxHours hours or less, and require approval where configured.`n`n%TestResult%"
    } else {
        "$($failed.Count) of $($rows.Count) tier-0 roles have weak activation settings. A stolen session or password for an eligible admin then becomes tier-0 access without a fresh MFA prompt or a second person seeing it.`n`n%TestResult%"
    }
    $md = "`n## PIM activation settings`n`n" + (ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Role', 'MfaOrAuthContext', 'MaxActivation', 'Justification', 'Approval', 'EligibleExpires', 'Status')
    $md += "`nRoles and thresholds come from ``Tier0RoleTemplateIds``, ``PimApprovalRequiredRoleTemplateIds`` and ``PimMaxActivationHours`` in the config file.`n"
    $params.Result = $params.Result -replace '%TestResult%', $md
    Add-ZtTestResultDetail @params
}
