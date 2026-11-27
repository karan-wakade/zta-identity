Several tenant-wide defaults let people create accounts or services without an administrator: self-service sign-up for users with a verified email domain, self-service trial subscriptions, and user-created security groups. The retired MSOnline PowerShell module is also still reachable unless blocked, and is used by attack tooling because it predates many newer protections.

This check reads the authorization policy and compares these settings with hardened values. *Required* items fail the check; *Recommended* items are flagged for review.

**Remediation action**

- Update the settings with `Update-MgPolicyAuthorizationPolicy`: [authorizationPolicy resource](https://learn.microsoft.com/graph/api/resources/authorizationpolicy).
- [Block MSOnline PowerShell](https://learn.microsoft.com/powershell/azure/active-directory/overview) by setting `blockMsolPowerShell` to `true`.

**Sources:** CISA SCuBA MS.AAD, EIDSCA AP settings, Maester MT.1185. Replaces ZTA placeholder 21843.
<!--- Results --->
%TestResult%
