Report-only mode is meant for a short evaluation window before enforcing a policy. Policies left in report-only or disabled for weeks give no protection, but they make the policy list look more complete than it is. Microsoft-managed policies are created in report-only and are easy to forget.

This check lists every policy that isn't enabled, how long since it last changed, and flags those unchanged for longer than `CaStaleDays` (default 30) in the config file.

**Remediation action**

- Review report-only impact in the [Conditional Access insights workbook](https://learn.microsoft.com/entra/identity/conditional-access/howto-conditional-access-insights-reporting), then enforce or delete each listed policy.
- Review [Microsoft-managed policies](https://learn.microsoft.com/entra/identity/conditional-access/managed-policies) and turn them on or opt out explicitly.

**Sources:** Maester MT.1224.
<!--- Results --->
%TestResult%
