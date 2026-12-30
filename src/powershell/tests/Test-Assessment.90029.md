Synced passkeys are a good upgrade from passwords for most users. For admins they add a dependency, because the key is copied to a cloud account such as iCloud Keychain or Google Password Manager that you don't control. Device-bound passkeys stay on one security key or device.

Microsoft moved tenants to passkey profiles during 2026, so the current settings may not be ones you chose. This check shows which passkey types each target group can register, and whether an admin Conditional Access policy limits them. It looks for a policy that targets Global Administrator and all apps.

**Remediation action**

- Create a device-bound profile with attestation for your admin group: [Passkey profiles](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-passkey-profiles).
- Require an authentication strength for admin roles that lists the allowed security key models (AAGUIDs): [Authentication strength advanced options](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strength-advanced-options).
<!--- Results --->
%TestResult%
