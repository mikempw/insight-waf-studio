# Studio MCP tools

Studio implements the tools capability of [MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) with the official TypeScript SDK. No model, cloud service or additional listener is required. BIG-IP MCPD remains the authority for live device acceptance.

## Start offline

In an extracted Windows operator directory run `.\node.exe studio-mcp.mjs` from an MCP client's stdio configuration. On a built Linux controller use `node studio-mcp.mjs` after installing the locked dependencies as described in [Studio deployment](STUDIO-DEPLOYMENT.md). Use absolute paths in clients that launch in another directory. For example, this local client configuration enables offline verification only.

```json
{
  "mcpServers": {
    "studio": {
      "command": "node",
      "args": ["/absolute/path/to/Studio-Operator-1.06/studio-mcp.mjs"]
    }
  }
}
```

The client initializes, sends the initialized notification, discovers tools with `tools/list`, then invokes `tools/call`. Close stdin to end the session. Results contain the same JSON in text and structured form. A protocol error rejects invalid arguments or unknown tools. An execution failure returns `isError`. Inspect the application status before retrying an interrupted call.

`studio_offline_verify` takes a scoped TMOS listing in `base` and a supported transaction in `change`. This example uses synthetic documentation addresses.

```json
{
  "base": "sys global-settings { hostname sandbox.invalid }\n",
  "change": "create ltm node /Common/shop-node address 192.0.2.12"
}
```

The tool requires the packaged pinned engines, strict Rust and WASM agreement, generated inverse and explicit restoration. Review its risk decision. Offline success supplies no deployment receipt. The standalone browser continues to run WASM locally without opening a server.

## Connect a trusted local client

Start Studio first. Set environment variables on the MCP process only. Use a trusted local client and keep policy content, listings, receipts and tool logs private. Anyone controlling the client can use every capability you expose to it.

| Variable | Use |
| --- | --- |
| `STUDIO_MCP_TOOLS` | Comma-separated exact tool names. Omit for offline-only. Start with `studio_plan_status,bigip_devices`. |
| `STUDIO_MCP_TOKEN_FILE` | Absolute path to the operator token for the local controller. Never include token contents in client configuration. |
| `STUDIO_MCP_PORT` | Trusted loopback Studio port, default 8090. Verify the listening process before connecting. |
| `STUDIO_MCP_RECEIPT` | Required to expose deploy or rollback. Set it to the specific reviewed receipt. The tool argument must match it. |
| `STUDIO_MCP_DEVICE_ID`, `STUDIO_MCP_DEVICE_TOKEN_FILE` | Required for `bigip_connect`. Select one device previously saved through the Studio UI and an absolute path to its iControl token. Call with only `id`. |

The bridge signs in to 127.0.0.1, holds one Studio session, refuses redirects and logs out on close. It never accepts an arbitrary API path, actor, device password or access token in tool arguments. Each call passes through Studio role, session, audit and feature checks. Select only tools needed for the current task. An allowlisted tool can still be unavailable on a given controller. Use the Studio UI for interactive TLS trust and initial credential entry. When the VE explicitly reports ASM provisioning level none, Studio supports device inspection only. It distinguishes unavailable WAF inventory from a successful empty policy list.

## Review, apply and restore

The connected controller routes deployment and rollback through [Temporal delivery](STUDIO-DEPLOYMENT.md#temporal-delivery-in-studio). The status and review responses include the worker state and last local job outcome. The worker cannot create an approval. If delivery is unavailable, keep the receipt and inspect status before taking further action.

1. Enroll a standalone target through Studio. Keep the existing controller home and journal.
2. Enable `studio_plan_review,studio_plan_status`. Supply only `change` to review. Check the exact proposal, inverse and service expectations. A reviewed receipt is bound to the enrolled target, actor, state and proposal.
3. To authorize a particular change, restart the client with its receipt pinned and enable `studio_plan_deploy,studio_plan_status,studio_plan_rollback`. Pass the matching `receipt` to deploy. Studio rechecks drift, rollback, service health and the journal. Never resubmit if the response is lost.
4. Check status. `RETAINED` identifies a committed change with recovery available. Use rollback with its receipt in reverse deployment order. Confirm `RESTORED`. `RECOVERED_FAILURE` means the attempted change failed and the adapter restored the service. Check the journal for any unconfirmed outcome.

## Scope and evidence

[The action registry](lib/action-tools.mjs) defines the 40 controller contracts, including device connections and policy previews, staging simulation, guided replay, sandbox provisioning, trusted VE inspection, validation, enrollment and the four plan operations. The authenticated browser API calls a session-scoped MCP server through linked in-process SDK transports. The lab child and optional client entry point use stdio. Device adapters still use their native protocols. This distribution exposes no Streamable HTTP MCP endpoint. Legacy inactive writes stay disabled. Separate historical fixtures, direct appliance administration, and external Replay processes are outside the Studio tool interface.

[Earlier paired observations](evidence/mcp-controller.json) cover fixed transactions on standalone TMOS 17.5.1.6 build 0.0.25. That trial reviewed a TLS profile without committing it. The [subsequent wizard exercises](MCP-QUALIFICATION.md) committed and restored TLS profiles, certificate references and virtual server bindings. These checks cover configuration state only. Both VEs committed and restored a temporary node, pool and virtual server. They also exercised the two-object batch, member priority, automatic recovery after a forced service check failure and consumed receipt refusal. The live exercises check the same plan tools called by Studio. They do not establish universal appliance compatibility or live execution of every registered tool. Reproduce client, schema and qualification tests from a built checkout with `node --test test/studio-mcp.test.mjs test/rc39-authorization.test.mjs test/plan-qualification.test.mjs test/verified-plan.test.mjs`.
