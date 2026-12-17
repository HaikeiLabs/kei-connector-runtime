### Security: a deny on an agent's group now denies that agent

Policy bundles may carry the optional `agent_group_memberships` field, the
effective groups of each agent assigned to the installation. A deny policy
whose source is `group:<name>` now also denies a call made by an agent in that
group, on every local path: harness tools, connector plans, unregistered tools,
Pi paths, shell commands and MCP tools. An agent's groups never satisfy a
permit. Bundles without the field decide exactly as before. Requires
kei-connector-contracts v0.24.0.
