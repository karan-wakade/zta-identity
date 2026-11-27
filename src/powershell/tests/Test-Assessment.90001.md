Federating a domain makes an external identity provider (AD FS, another IdP) the authority for every user in that domain. Attackers who reach Global Administrator or Hybrid Identity Administrator commonly add a new federated domain, or swap the signing certificate on an existing one, to keep a persistent way back in: they can mint tokens for any user of the domain without knowing passwords or passing MFA.

This check lists every federated domain with its issuer, sign-in host, signing certificate validity and MFA trust behaviour, and flags domains that are not on your expected list.

**Remediation action**

- Remove federation from domains you don't expect: [Update-MgDomainFederationConfiguration / convert to managed](https://learn.microsoft.com/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication).
- Add expected domains to `ExpectedFederatedDomains` in `identity-assessment.config.json`.
- Alert on `Set domain authentication` and `Set federation settings on domain` audit events.

**Sources:** CISA SCuBA MS.AAD, Midnight Blizzard / AADInternals federation backdoor techniques.
<!--- Results --->
%TestResult%
