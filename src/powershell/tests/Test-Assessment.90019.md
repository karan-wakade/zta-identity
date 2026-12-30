Entra blocks agents from the most powerful directory roles, such as Global Administrator, and from a short list of Graph permissions. Many sensitive ones are still allowed, including Exchange Administrator, SharePoint Administrator and AI Administrator, and most application permissions. An agent acts on text it reads, so instructions hidden in an email or document can end up using whatever access the agent has.

This check covers agent identities, blueprints and agent user accounts. It lists directory roles (active, eligible, or through a role-assignable group) and high-risk Microsoft Graph application permissions. Blueprints owned by Microsoft are checked for roles only.

**Remediation action**

- Replace the role or permission with narrower access, ideally time-bound through an access package: [Authorization in Entra Agent ID](https://learn.microsoft.com/entra/agent-id/authorization-agent-id).
- Prefer delegated permissions, so the agent can't do more than the user it works for.
- Record accepted agents in `ApprovedPrivilegedAgentIds`.
<!--- Results --->
%TestResult%
