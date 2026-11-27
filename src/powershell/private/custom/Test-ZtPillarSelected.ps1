function Test-ZtPillarSelected {
	<#
	.SYNOPSIS
		[Custom] Decides whether a pillar is in scope for this run.

	.DESCRIPTION
		Upstream logic treats -Pillar 'All' as every pillar. The custom identity profile
		runs with -Pillar 'All' (so Identity and AI tests can run together) but limits the
		work to the pillars listed in the PSFConfig setting 'ZeroTrustAssessment.Custom.Pillars'.
		When that setting is empty, upstream behaviour is unchanged.

	.PARAMETER Requested
		The -Pillar value the assessment was started with.

	.PARAMETER Pillar
		The pillar (or pillars) the caller wants to run work for.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param (
		[string]
		$Requested,

		[string[]]
		$Pillar
	)

	if ($Requested -and $Requested -ne 'All') {
		return [bool]($Pillar -contains $Requested)
	}

	$customPillars = @(Get-PSFConfigValue -FullName 'ZeroTrustAssessment.Custom.Pillars' -Fallback @())
	if ($customPillars.Count -eq 0) { return $true }

	foreach ($p in $Pillar) {
		if ($customPillars -contains $p) { return $true }
	}
	return $false
}
