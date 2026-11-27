Certificate-based authentication maps a certificate to a user with *username bindings*. Low-affinity bindings (the certificate's PrincipalName/UPN, RFC822 email, or issuer and subject) only check a value written into the certificate. Anyone who can get a certificate issued with a chosen value from a CA you trust, through a misconfigured template or a compromised issuing CA, can sign in as that user. High-affinity bindings (issuer and serial number, subject key identifier, SHA1 public key) tie the user to one specific certificate.

If CBA is enabled, this check lists the user bindings and fails when any use low affinity. The default authentication mode and CRL validation setting are shown for context.

**Remediation action**

- Move to high-affinity bindings and populate `certificateUserIds` on users: [Configure CBA username binding](https://learn.microsoft.com/entra/identity/authentication/how-to-certificate-based-authentication#step-4-configure-username-binding-policy).
- Require CRL validation for your issuing CAs.
<!--- Results --->
%TestResult%
