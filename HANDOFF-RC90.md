# Insight BIG-IP Studio RC.90

The [private MCP service](lib/pool-mcp-service.mjs) accepts the four scoped LTM pool tools on a host-supplied stream. A separate state machine checks the controller's sequence, validates the plan and binds the session before the adapter sees an operation. The service reserves the target and requires an independent dispatch claim before the first write. A failed acknowledgment requires two settled reads before an inverse. An interrupted reservation remains held.

Run `node --test test/pool-mcp-service.test.mjs test/rc88-deployment*.test.mjs`. The service tests use a simulated adapter. They cover malformed bindings, out-of-scope operations, missing license verification, denial, lost control, unsuccessful probes and conditional restoration.

No listener or HTTP write endpoint has been activated. The host still needs a qualified device adapter, verified independent authority and exclusive management control. The [previous handoff](HANDOFF-RC89.md) documents the pinned offline engine. Historical appliance evidence and the 73 recovery holds remain separate from service tests.
