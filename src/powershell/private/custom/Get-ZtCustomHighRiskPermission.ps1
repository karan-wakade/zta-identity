function Get-ZtCustomHighRiskPermission {
	<#
	.SYNOPSIS
		[Custom] Returns the default list of Microsoft Graph permissions treated as high-risk.

	.DESCRIPTION
		Wildcard patterns for permissions that expose mail, files or chats, or that change identities,
		roles or policies. Used by 90019 and 90021 when HighRiskPermissionPatterns is not set in the
		config file. Kept in one place so both checks agree.

	.EXAMPLE
		PS C:\> Get-ZtCustomHighRiskPermission

		Returns the default patterns.
	#>
	[CmdletBinding()]
	[OutputType([string[]])]
	param ()

	@(
		# Mail, files, chats, meetings
		'Mail.Read', 'Mail.Read.*', 'Mail.ReadWrite*', 'Mail.Send*', 'MailboxSettings.ReadWrite*', 'full_access_as_app'
		'Files.Read.All', 'Files.ReadWrite*', 'Sites.Read.All', 'Sites.ReadWrite.All', 'Sites.Manage.All', 'Sites.FullControl.All'
		'Chat.Read*', 'ChatMessage.Read*', 'ChannelMessage.Read*', 'Calendars.ReadWrite*', 'Notes.Read.All', 'Notes.ReadWrite.All'
		'OnlineMeetingTranscript.Read*', 'OnlineMeetingRecording.Read*'
		# Identities, roles, policies
		'Directory.ReadWrite.All', 'Directory.AccessAsUser.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All'
		'Application.ReadWrite*', 'AppRoleAssignment.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All', 'RoleManagement.ReadWrite*'
		'Policy.ReadWrite.*', 'UserAuthenticationMethod.ReadWrite*', 'Domain.ReadWrite.All', 'AgentIdentityBlueprint.*ReadWrite*'
		'DeviceManagement*.ReadWrite.All', 'MCP.*'
	)
}
