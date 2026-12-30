A custom authentication strength defines which methods satisfy a Conditional Access policy. If someone adds SMS, voice or a multi-use Temporary Access Pass to make a rollout easier, every policy using that strength accepts it, and the policy page doesn't show it.

This check looks at custom strengths only. Microsoft's built-in strengths can't be changed.

**Remediation action**

- Edit the strength and remove the listed methods, or switch the policy to the built-in *Phishing-resistant MFA* strength: [Custom authentication strengths](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strength-advanced-options).
<!--- Results --->
%TestResult%
