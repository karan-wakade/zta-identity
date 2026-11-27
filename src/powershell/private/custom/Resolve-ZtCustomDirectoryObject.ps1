function Resolve-ZtCustomDirectoryObject {
	<#
	.SYNOPSIS
		[Custom] Looks up directory objects by ID in bulk.

	.DESCRIPTION
		Calls directoryObjects/getByIds (up to 1000 IDs per request) and returns a hashtable of
		ID -> object for the IDs that still exist. IDs missing from the result no longer exist
		(or are not visible to the signed-in account).

	.PARAMETER Id
		The object IDs to resolve. Non-GUID values (such as 'All' or 'GuestsOrExternalUsers') are ignored.

	.PARAMETER Type
		Object types to search, e.g. 'user', 'group'. Defaults to user and group.

	.EXAMPLE
		PS C:\> Resolve-ZtCustomDirectoryObject -Id $policy.conditions.users.excludeUsers

		Returns the users and groups that still exist, keyed by ID.
	#>
	[CmdletBinding()]
	param (
		[AllowEmptyCollection()]
		[string[]]
		$Id,

		[string[]]
		$Type = @('user', 'group')
	)

	$result = @{}
	$guids = @($Id | Where-Object { $_ -as [guid] } | Sort-Object -Unique)
	if ($guids.Count -eq 0) { return $result }

	for ($i = 0; $i -lt $guids.Count; $i += 1000) {
		$chunk = @($guids[$i..([Math]::Min($i + 999, $guids.Count - 1))])
		$body = @{ ids = $chunk; types = $Type } | ConvertTo-Json -Compress
		$objects = Invoke-ZtGraphRequest -RelativeUri 'directoryObjects/getByIds' -Method POST -Body $body -ApiVersion v1.0 -DisableCache -ErrorAction Stop
		foreach ($o in @($objects)) {
			if ($o.id) { $result[[string]$o.id] = $o }
		}
	}
	$result
}
