<#
.SYNOPSIS
    Runs all the cmdlets to gather tenant information.
#>

function Invoke-ZtTenantInfo {
    [CmdletBinding()]
    param (
        # The database to export the tenant information to.
        $Database,

        # The Zero Trust pillar to assess. Defaults to All.
        [ValidateSet('All', 'Identity', 'Devices', 'Network', 'Data', 'Infrastructure', 'SecOps', 'AI')]
        [string]
        $Pillar = 'All'
    )

    Add-ZtTenantOverview # Always run (shown on dashboard)
    Add-ZtAgentOverview # Always run (shown on dashboard)

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'AI')) {
        Add-ZtAgentOwnershipDistribution -Database $Database
    }

    # Only run if Pillar is All or Identity
    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Identity')) {
        # [Custom] These overviews read the SignIn table and the all-user registration report.
        # In the targeted identity profile those exports are skipped, so only the privileged-user view runs.
        if (-not (Get-PSFConfigValue -FullName 'ZeroTrustAssessment.Custom.TargetedMode' -Fallback $false)) {
            Add-ZtOverviewCaMfa -Database $Database
            Add-ZtOverviewCaDevicesAllUsers -Database $Database
            Add-ZtOverviewAuthMethodsAllUsers -Database $Database
        }
        Add-ZtOverviewAuthMethodsPrivilegedUsers -Database $Database
    }

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Network')) {
        Add-ZtOverviewPrivateAccess
    }

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Data')) {
        Add-ZtOverviewSensitivityLabelProtection
    }

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Devices')) {
        $IntunePlan = Get-ZtLicenseInformation -Product Intune
        Add-ZtDeviceOverview -Database $Database

        if ($null -ne $IntunePlan) {
            Add-ZtDeviceWindowsEnrollment
            Add-ZtDeviceEnrollmentRestriction
            Add-ZTDeviceCompliancePolicies
            Add-ZTDeviceAppProtectionPolicies
        }
    }

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Network')) {
        Add-ZtOverviewM365ProtectionCircuit
    }

    if ((Test-ZtPillarSelected -Requested $Pillar -Pillar 'Data')) {
        Add-ZtDlpWorkloadCoverage
    }
}
