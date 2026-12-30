Agents from other vendors arrive as a blueprint owned by the vendor's tenant. The vendor holds the blueprint's credentials, so a breach there gives an attacker the access those agents have in your tenant.

This check lists blueprints owned by organizations other than yours and Microsoft. Unverified publishers that you haven't approved fail; verified ones you haven't approved are marked Investigate.

**Remediation action**

- Disable or remove blueprints nobody can explain. Disabling a blueprint blocks all of its agents.
- Review what the approved ones can access, and add their owner tenant IDs to `ApprovedAgentPublisherTenantIds`.
- [Best practices for Entra Agent ID](https://learn.microsoft.com/entra/agent-id/best-practices-agent-id)
<!--- Results --->
%TestResult%
