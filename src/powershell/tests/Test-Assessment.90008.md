When a group or user referenced by a Conditional Access policy is deleted, Entra keeps the stale object ID in the policy. If it was an *included* group, the policy no longer applies to anyone through it and nothing warns you. If it was an *excluded* object, the leftover ID makes the policy harder to review.

This check resolves every user, group and role ID referenced by any Conditional Access policy (enabled, report-only or disabled) and lists the ones that no longer exist.

**Remediation action**

- Edit each listed policy and replace or remove the missing reference: [Conditional Access policy components](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-policies).

**Sources:** Maester MT.1038 / MT.1066.
<!--- Results --->
%TestResult%
