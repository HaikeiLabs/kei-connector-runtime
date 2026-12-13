# Tool manifest v4

A tool manifest tells Kei which tools your harness has. The format is
`kei.tool-manifest/v4`. kei-proxy reads it during `kei-proxy runtime bootstrap`
(the file named by `KEI_TOOL_MANIFEST`) and on the authenticated socket
endpoint `POST /v1/tools:register`.

v2 and v3 were sunset on 2026-12-11. Send v4. See
[how to move an older manifest](tool-manifest-v3.md).

## Before you sync: replace or merge

`sync_mode` is optional:

- `replace` (the default) removes every tool this installation registered that
  is not in the manifest.
- `merge` adds or updates the listed tools and never removes one.

```json
{
  "schema": "kei.tool-manifest/v4",
  "sync_mode": "merge",
  "tools": [
    {
      "name": "reddit.search",
      "service": "reddit",
      "source": "example_bot",
      "operation_class": "read",
      "description": "Search a subreddit for posts that match a query.",
      "route": {
        "harness_executor": {
          "executor": "example-bot",
          "registration": "reddit.search"
        }
      }
    }
  ]
}
```

The [full field reference](https://github.com/HaikeiLabs/agentware/blob/main/docs/tool-manifest-versions.md)
also has a connector example.

## Connector tools

A `connector_binding` entry must include the registered agent and connector
IDs, non-empty `required_capabilities`, and a plan. The runtime validates the
plan with the same closed plan validator used by v2 bundle authorization. The
plan declares closed object schemas for model arguments and hidden context,
then maps them to a bounded set of operations. Each operation must use a
registered capability and declared resource type, and its provider input must
be a JSON object template. Invalid or incomplete plans are rejected before
registration is sent to the catalog.

The plan is metadata, not a grant. The catalog still checks that the agent is
assigned to the runtime installation and that the connector is in the same
workspace. Policy must still explicitly allow the requested
tool/capability/resource. Runtime authorization validates call arguments
against the plan in the active bundle; the runtime does not execute the
provider call.

## Harness-executor tools

A `harness_executor` entry must not have a plan, `required_capabilities` or
`resource_types`. The route must identify its executor and registration. Other
v4 tool metadata follows the catalog's v4 contract.

## Negotiation

kei-proxy asks for v4 and counts a sync as successful only when the catalog
confirms v4. See [protocol negotiation](contracts/tool-manifest-negotiation.md).
