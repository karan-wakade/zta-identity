When soft-matching or hard-matching is allowed, an object synchronized from on-premises Active Directory can be joined to an existing cloud account by matching its UPN, proxy address or ImmutableId. An attacker with write access to on-prem AD can use this to take over a cloud-only account, including an administrator, and set its password from on-prem.

This check confirms that both takeover protections are enabled on the synchronization configuration.

**Remediation action**

- Enable both protections with `Update-MgDirectoryOnPremiseSynchronization`: [Block soft matching and hard-match takeover](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-syncservice-features).

**Sources:** Maester MT.1073, Entra Connect hardening guidance.
<!--- Results --->
%TestResult%
