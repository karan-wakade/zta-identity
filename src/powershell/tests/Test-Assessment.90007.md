Conditional Access exclusions are often added for a migration, an incident or a single app and never revisited. An object excluded from a policy and not included in any other one can end up with no MFA, device or session controls at all. Exclusion groups are also an attractive target: adding an account to one quietly removes it from the policy.

This check takes every user, group and role excluded from an enabled policy and confirms it is explicitly included in at least one other enabled policy. Break-glass accounts from the config file are skipped.

**Remediation action**

- For each listed object, either remove the exclusion or create a compensating policy that includes it: [Plan a Conditional Access deployment](https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access).
- Protect exclusion groups with a restricted management administrative unit.

**Sources:** Maester MT.1036.
<!--- Results --->
%TestResult%
