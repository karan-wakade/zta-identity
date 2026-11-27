The authentication methods policy decides which second factors users can register and use. Email one-time passcodes enabled for all users turn a mailbox compromise into an MFA bypass. Without system-preferred MFA, users are prompted for whatever method they used last, even when they have a stronger one. Software OATH codes and Authenticator OTP codes can be phished.

This check fails on settings that leave a weak path open and flags others for review. SMS and voice are covered by upstream check 21804.

**Remediation action**

- Limit Email OTP to guests: [Email one-time passcode authentication](https://learn.microsoft.com/entra/external-id/one-time-passcode).
- [Enable system-preferred MFA](https://learn.microsoft.com/entra/identity/authentication/concept-system-preferred-multifactor-authentication).
- [Run a registration campaign](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign) for Microsoft Authenticator.

**Sources:** EIDSCA AG/AM/AT settings, CISA SCuBA MS.AAD.3.
<!--- Results --->
%TestResult%
