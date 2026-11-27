Inbound trust settings tell Entra to accept MFA and device-compliance claims issued by another tenant. When they are set on the default policy, any external tenant, including one an attacker creates in minutes, can satisfy your Conditional Access MFA and device requirements for its guest accounts. Inbound automatic redemption lets partner users be added without a consent prompt, which removes a visible step from guest onboarding.

This check flags inbound trust or automatic redemption on the default policy, and lists partner tenants that have them so you can confirm each one.

**Remediation action**

- Turn off inbound trust and automatic redemption in the default policy: [Configure cross-tenant access settings for B2B collaboration](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration).
- Grant trust only to specific partner organisations that you have reviewed.
<!--- Results --->
%TestResult%
