By default any user can sign in to tools such as Azure CLI and Graph PowerShell and read most of the directory. Few users need them. Requiring assignment stops a phished ordinary account from using them.

This check looks at a list of Microsoft's own admin tools and shows whether each is open to everyone, limited to assigned users, or disabled, plus how many groups and users are assigned.

**Remediation action**

- On each enterprise app, set **Assignment required** to **Yes** and assign the admin groups that need it: [Restrict an app to a set of users](https://learn.microsoft.com/entra/identity-platform/howto-restrict-your-app-to-a-set-of-users).
- If the app isn't registered yet, create its service principal first with `New-MgServicePrincipal -AppId <appId>`.
- Check that scripts and pipelines that sign in as a user are assigned before you turn this on.
<!--- Results --->
%TestResult%
