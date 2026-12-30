Agent identities don't have their own credentials. They get tokens through the blueprint they were created from, so one leaked blueprint secret exposes every agent under it. Microsoft doesn't recommend secrets or certificates on blueprints in production.

This check lists blueprints registered in your tenant that have an unexpired client secret (Fail) or only certificates (Investigate).

**Remediation action**

- Use a managed identity as a federated identity credential on the blueprint, then delete the secret or certificate: [Create an agent identity blueprint](https://learn.microsoft.com/entra/agent-id/create-blueprint).
- Block new secrets with an app management policy: [Application management policies](https://learn.microsoft.com/graph/api/resources/applicationauthenticationmethodpolicy).
<!--- Results --->
%TestResult%
