External authentication methods (EAM) let a third-party MFA provider satisfy Entra MFA requirements, including Conditional Access policies and authentication strengths. Anyone who can register an EAM, or who compromises the provider or its app registration, can satisfy MFA for every user the method targets.

This check lists every external authentication method, its provider endpoints and targets, and flags enabled methods that are not on your expected list.

**Remediation action**

- Disable or delete external authentication methods you don't recognise: [Manage external authentication methods](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-external-method-manage).
- Scope expected methods to the groups that need them, not *All users*.
- Add expected methods (display name or app ID) to `ExpectedExternalAuthMethods` in `identity-assessment.config.json`.
<!--- Results --->
%TestResult%
