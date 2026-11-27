function Export-ZtGraphEntityTargetedUser {
	<#
	.SYNOPSIS
		[Custom] Exports only the users the identity tests actually need.

	.DESCRIPTION
		Replaces the full 'User' and 'UserRegistrationDetails' exports (every user in the tenant)
		with a targeted set:
		  + Users holding a directory role (active, PIM-assigned or PIM-eligible), directly or via a role-assignable group
		  + Emergency access (break-glass) accounts from the configuration file, including members of break-glass groups

		Mode 'User' writes the 'User' table. Mode 'UserRegistrationDetails' reads that table's users and writes their
		registration details. Lookups are sent through Graph $batch (20 per call), so a few hundred privileged users
		cost a handful of requests instead of paging through the whole directory.

	.PARAMETER ExportPath
		The path where exported data (and the database) are stored.

	.PARAMETER Name
		The name of the export (and its folder). 'User' or 'UserRegistrationDetails'.

	.PARAMETER Mode
		Which table to build: 'User' or 'UserRegistrationDetails'.

	.PARAMETER InputNames
		Exports to read principals from (User mode). Missing or not-scheduled inputs are ignored.

	.PARAMETER Select
		Properties to request for each user (User mode).
	#>
	[CmdletBinding()]
	param (
		[Parameter(Mandatory = $true)]
		[string]
		$ExportPath,

		[Parameter(Mandatory = $true)]
		[string]
		$Name,

		[ValidateSet('User', 'UserRegistrationDetails')]
		[string]
		$Mode = 'User',

		[string[]]
		$InputNames = @(),

		[string]
		$Select = 'id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,externalUserState,passwordPolicies,onPremisesSyncEnabled,signInActivity'
	)

	if (Get-ZtConfig -ExportPath $ExportPath -Property $Name) {
		Write-PSFMessage "Skipping {0} since it was downloaded previously" -StringValues $Name -Tag Export, redundant, skip
		Update-ZtProgressState -WorkerId $Name -WorkerName $Name -WorkerStatus 'Running' -WorkerDetail 'Skipped (cached)'
		return
	}

	$folderPath = Join-Path -Path $ExportPath -ChildPath $Name
	Clear-ZtFolder -Path $folderPath

	#region Helpers
	function Wait-ZtiExportInput {
		# Wait for inputs that are scheduled in this run but not finished yet.
		# Inputs that are not scheduled (excluded, not licensed) are skipped.
		param ([string]$ExportPath, [string[]]$Names, [int]$TimeoutMinutes = 30)
		$limit = (Get-Date).AddMinutes($TimeoutMinutes)
		$scheduled = @(Get-PSFConfigValue -FullName 'ZeroTrustAssessment.Custom.ScheduledExports' -Fallback @())
		foreach ($inputName in $Names) {
			if ($scheduled -notcontains $inputName -and -not (Test-Path (Join-Path $ExportPath $inputName))) { continue }
			while (-not (Get-ZtConfig -ExportPath $ExportPath -Property $inputName)) {
				if ((Get-Date) -gt $limit) {
					Write-PSFMessage -Level Warning "[Custom] Timed out waiting for export '$inputName'. Continuing with the data available."
					break
				}
				Start-Sleep -Seconds 2
			}
		}
	}

	function Read-ZtiExportFolder {
		param ([string]$ExportPath, [string]$ExportName)
		$inputFolder = Join-Path $ExportPath $ExportName
		if (-not (Test-Path $inputFolder)) { return }
		foreach ($file in Get-ChildItem -Path $inputFolder -File -Filter '*.json') {
			if ($file.Name -like '*-model.json') { continue }
			(Import-PSFJson -Path $file.FullName -Encoding UTF8NoBom).value
		}
	}

	function Write-ZtiPage {
		param ([string]$Folder, [string]$Name, [int]$Index, $Items)
		$filePath = Join-Path $Folder "$Name-$Index.json"
		@{ value = @($Items) } | Export-PSFJson -Path $filePath -Depth 100 -Encoding UTF8NoBom
	}
	#endregion Helpers

	$pageSize = 500

	if ($Mode -eq 'User') {
		Wait-ZtiExportInput -ExportPath $ExportPath -Names $InputNames

		$ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
		foreach ($inputName in $InputNames) {
			foreach ($item in Read-ZtiExportFolder -ExportPath $ExportPath -ExportName $inputName) {
				if ($item.principal) {
					# Role assignment / schedule instance rows
					if ($item.principal.'@odata.type' -eq '#microsoft.graph.user' -and $item.principal.id) { $null = $ids.Add([string]$item.principal.id) }
				}
				elseif ($item.'@odata.type' -eq '#microsoft.graph.user' -and $item.id) {
					# *Group export rows (members of role-assignable groups)
					$null = $ids.Add([string]$item.id)
				}
			}
		}

		# Emergency access accounts from the configuration file
		$upns = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
		foreach ($account in @(Get-PSFConfigValue -FullName 'ZeroTrustAssessment.EmergencyAccessAccounts' -Fallback @())) {
			if (-not $account) { continue }
			if ($account.Type -eq 'Group' -and $account.Id) {
				try {
					foreach ($member in Get-ZtGroupMember -GroupId $account.Id -Recurse -ErrorAction Stop) {
						if ($member.id) { $null = $ids.Add([string]$member.id) }
					}
				}
				catch { Write-PSFMessage -Level Warning "[Custom] Could not resolve break-glass group $($account.Id): $_" }
			}
			elseif ($account.Id) { $null = $ids.Add([string]$account.Id) }
			elseif ($account.UserPrincipalName) { $null = $upns.Add([string]$account.UserPrincipalName) }
		}

		$keys = @($ids) + @($upns)
		Write-PSFMessage "[Custom] Targeted user export: $($keys.Count) users (privileged + break-glass)" -Tag Export, custom
		Update-ZtProgressState -WorkerId $Name -WorkerName $Name -WorkerStatus 'Running' -WorkerDetail "Batch: $($keys.Count) targeted users"

		$users = [System.Collections.Generic.List[object]]::new()
		if ($keys.Count -gt 0) {
			$responses = Invoke-ZtGraphBatchRequest -Path "users/{0}?`$select=$Select" -ArgumentList $keys -ApiVersion beta -Matched -ErrorAction SilentlyContinue
			foreach ($pair in $responses) {
				if ($pair.Success -and $pair.Result) { $users.Add($pair.Result) }
				else { Write-PSFMessage -Level Warning "[Custom] Could not read user '$($pair.Argument)'" }
			}
		}

		# Deduplicate (a UPN and an ID can point at the same user)
		$unique = @($users | Group-Object { $_.id } | ForEach-Object { $_.Group[0] })
		for ($i = 0; $i * $pageSize -lt $unique.Count; $i++) {
			Write-ZtiPage -Folder $folderPath -Name $Name -Index $i -Items ($unique | Select-Object -Skip ($i * $pageSize) -First $pageSize)
		}
	}
	else {
		# UserRegistrationDetails for the targeted users only
		$userIds = @(Read-ZtiExportFolder -ExportPath $ExportPath -ExportName 'User' | ForEach-Object { $_.id } | Where-Object { $_ } | Sort-Object -Unique)
		Update-ZtProgressState -WorkerId $Name -WorkerName $Name -WorkerStatus 'Running' -WorkerDetail "Batch: $($userIds.Count) registration records"

		$records = [System.Collections.Generic.List[object]]::new()
		if ($userIds.Count -gt 0) {
			$responses = Invoke-ZtGraphBatchRequest -Path 'reports/authenticationMethods/userRegistrationDetails/{0}' -ArgumentList $userIds -Matched -ErrorAction SilentlyContinue
			foreach ($pair in $responses) {
				if ($pair.Success -and $pair.Result) { $records.Add($pair.Result) }
			}
		}
		for ($i = 0; $i * $pageSize -lt $records.Count; $i++) {
			Write-ZtiPage -Folder $folderPath -Name $Name -Index $i -Items ($records | Select-Object -Skip ($i * $pageSize) -First $pageSize)
		}
	}

	Set-ZtConfig -ExportPath $ExportPath -Property $Name -Value $true
}
