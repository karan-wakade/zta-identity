function Get-ZtCustomSetting {
	<#
	.SYNOPSIS
		[Custom] Reads a value from the "TestSettings" section of the identity profile config file.

	.DESCRIPTION
		Start-IdentityAssessment.ps1 stores the TestSettings object from identity-assessment.config.json
		in the PSFConfig setting 'ZeroTrustAssessment.Custom.Settings'. Custom tests call this to read
		their thresholds and allow-lists, falling back to a default when the key is missing.

	.PARAMETER Name
		The setting name, e.g. 'PimMaxActivationHours'.

	.PARAMETER Default
		Value to return when the setting is not present.

	.EXAMPLE
		PS C:\> Get-ZtCustomSetting -Name 'PimMaxActivationHours' -Default 8

		Returns the configured maximum PIM activation duration, or 8.
	#>
	[CmdletBinding()]
	param (
		[Parameter(Mandatory = $true)]
		[string]
		$Name,

		$Default
	)

	$settings = Get-PSFConfigValue -FullName 'ZeroTrustAssessment.Custom.Settings' -Fallback $null
	if ($null -eq $settings) { return $Default }

	$value = $null
	if ($settings -is [System.Collections.IDictionary]) {
		if ($settings.Contains($Name)) { $value = $settings[$Name] }
	}
	elseif ($settings.PSObject.Properties.Name -contains $Name) {
		$value = $settings.$Name
	}

	if ($null -eq $value) { return $Default }
	return $value
}
