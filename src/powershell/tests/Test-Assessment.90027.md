Apps are often excluded from an all-apps policy to fix a rollout problem and then forgotten. Unless another policy covers the app, users can reach it without MFA or a compliant device.

This check lists apps excluded from enabled all-apps policies that have no other enabled policy with a requirement for all users. It complements 90007, which does the same for users, groups and roles.

**Remediation action**

- Remove the exclusion, or add a separate policy with the strongest requirement the app supports: [Target resources in Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps).
- Exclusions for apps that no longer exist in the tenant can be deleted.
<!--- Results --->
%TestResult%
