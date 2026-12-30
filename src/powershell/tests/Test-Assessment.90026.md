Skipping MFA on "trusted" networks turns the network into a second factor. Anyone who reaches the office network, the VPN or a shared exit address then needs only a password. Old IP ranges make this worse, because they may belong to someone else by now.

This check lists enabled policies that require MFA but exclude locations. It passes if another enabled policy already requires MFA for all users and apps from everywhere.

**Remediation action**

- Remove the location exclusions, starting with policies for admin roles.
- If prompts are the concern, use a compliant device requirement or passkeys instead: [Require MFA for all users](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength).
<!--- Results --->
%TestResult%
