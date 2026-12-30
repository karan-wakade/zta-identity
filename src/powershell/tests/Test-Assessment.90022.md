If a group is excluded from a Conditional Access policy, anyone who can add members to it can switch that policy off for an account. Ordinary groups can be changed by their owners, by Groups and User Administrators, and by any app with group write permission. None of them need access to Conditional Access, and the policy itself shows no change.

This check lists groups excluded from enabled policies and whether they are protected, either because they are role-assignable or because they sit in a restricted management administrative unit. The upstream check for this (21832) isn't implemented yet.

**Remediation action**

- Put exclusion groups in a restricted management administrative unit: [Restricted management administrative units](https://learn.microsoft.com/entra/identity/role-based-access-control/admin-units-restricted-management).
- Groups synced from on-premises can't be protected this way. Replace them with cloud groups.
- For dynamic groups, make sure users can't edit the attributes used in the rule.
- Remove owners who don't need to manage the group.
<!--- Results --->
%TestResult%
