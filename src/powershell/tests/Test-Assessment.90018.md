A blueprint can hand its delegated permissions down to the agents created from it. When inheritance is set to *all allowed* for an API, every permission consented on the blueprint, now or later, applies to all of its agents. Inherited permissions aren't visible on the agent identity, so a review of the agent alone misses them.

This check flags blueprints with *all allowed* inheritance and shows which delegated permissions their agents receive today.

**Remediation action**

- List the exact scopes agents should inherit instead of allowing all: [Configure inheritable permissions for blueprints](https://learn.microsoft.com/entra/agent-id/configure-inheritable-permissions-blueprints).
- If the result says settings could not be read, run again with the Agent ID Administrator role active.
<!--- Results --->
%TestResult%
