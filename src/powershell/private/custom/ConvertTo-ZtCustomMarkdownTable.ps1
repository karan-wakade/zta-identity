function ConvertTo-ZtCustomMarkdownTable {
	<#
	.SYNOPSIS
		[Custom] Renders objects as a markdown table for test results.

	.DESCRIPTION
		Builds a markdown table from the given objects and an ordered list of column names.
		Values are passed through Get-SafeMarkdown so tenant data cannot break the report layout.
		Returns a short "None found." line when there are no rows.

	.PARAMETER InputObject
		The rows to render.

	.PARAMETER Column
		Property names to show, in order. They are also used as the column headers.

	.EXAMPLE
		PS C:\> ConvertTo-ZtCustomMarkdownTable -InputObject $rows -Column 'Domain', 'Status'

		Returns a two-column markdown table of the rows.
	#>
	[CmdletBinding()]
	param (
		[AllowNull()]
		[AllowEmptyCollection()]
		[object[]]
		$InputObject,

		[Parameter(Mandatory = $true)]
		[string[]]
		$Column
	)

	$rows = @($InputObject | Where-Object { $null -ne $_ })
	if ($rows.Count -eq 0) { return "None found.`n" }

	$sb = [System.Text.StringBuilder]::new()
	$null = $sb.AppendLine('| ' + ($Column -join ' | ') + ' |')
	$null = $sb.AppendLine('| ' + (($Column | ForEach-Object { ':---' }) -join ' | ') + ' |')
	foreach ($row in $rows) {
		$cells = foreach ($c in $Column) {
			$v = $row.$c
			if ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join ', ' }
			if ($null -eq $v -or "$v" -eq '') { '-' }
			# Values that are already markdown links are passed through unchanged
			elseif ("$v" -match '^\[.*\]\(https://[^)]+\)$') { "$v" }
			else { (Get-SafeMarkdown -Text "$v") -replace '\|', '\|' -replace '\r?\n', ' ' }
		}
		$null = $sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
	}
	$sb.ToString()
}
