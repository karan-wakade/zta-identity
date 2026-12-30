The Microsoft MCP Server for Enterprise lets AI clients such as VS Code or ChatGPT query your directory on behalf of the signed-in user. If an admin uses one, the client can read users, roles, policies and logs, and pass them to the AI model behind it.

This check lists clients with permissions on that server. Microsoft has deprecated it, so existing grants should be going away.

**Remediation action**

- Remove grants you no longer need and move to the newer server: [Get started with the MCP server](https://learn.microsoft.com/graph/mcp-server/get-started).
- On clients you keep, turn on **Assignment required**, then add them to `ApprovedMcpClientAppIds`.
<!--- Results --->
%TestResult%
