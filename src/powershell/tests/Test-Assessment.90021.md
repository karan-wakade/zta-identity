Users connect AI assistants, note takers and coding tools to their work account and grant them access to mail, files, calendars or chats. The data then leaves your tenant, and the app keeps access until the consent is removed.

This check searches enterprise apps for the names in `AiAppNamePrefixes` and lists their sensitive permissions, how many users consented, and whether access is limited to assigned users. Unapproved apps with sensitive access fail. An unapproved app without it is marked Investigate.

**Remediation action**

- For apps you don't accept, revoke the permissions and disable the app: [Review permissions granted to enterprise apps](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions).
- For apps you do accept, turn on **Assignment required** and add the app ID to `ApprovedAiAppIds`.
- Restrict user consent so new apps need review: [Configure user consent](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent).
<!--- Results --->
%TestResult%
