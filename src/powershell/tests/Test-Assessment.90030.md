Unused named locations are clutter until someone picks one for a new policy without knowing the ranges are years old. Locations marked as trusted matter even when unused, because Entra ID Protection lowers the risk score for sign-ins from them.

This check lists named locations that no enabled policy refers to. A policy that uses *All trusted locations* counts as using every trusted one.

**Remediation action**

- Remove the trusted mark first, then delete locations nobody needs: [Named locations](https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network).
<!--- Results --->
%TestResult%
