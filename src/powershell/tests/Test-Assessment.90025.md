PIM can require an authentication context when a role is activated, for example a fresh sign-in with a phishing-resistant method. The context is only a label. A Conditional Access policy has to do the enforcing, and if that policy is missing, disabled or report-only, the role settings look strict while nothing extra happens.

This check matches every context used in PIM role settings to an enabled Conditional Access policy.

**Remediation action**

- Create or enable a policy that targets the context and requires a phishing-resistant authentication strength and a sign-in frequency of *every time*: [Require authentication context on role activation](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings).
<!--- Results --->
%TestResult%
