# One change plan across BIG-IP modules

See the [Studio 1.06 handoff](HANDOFF-1.06.md) for the build and verification steps. The [connected Studio operator](STUDIO-DEPLOYMENT.md) checks the current proposal against its enrolled BIG-IP. Review the actual target and inverse before selecting **Approve and deploy**. The MCP operator owns device submission and service verification. The [original Studio 1.0 release](HANDOFF-1.0.md) has a separate [fixed command](OPERATOR-1.0.md). The [RC.45 restrictions](RC45.md) still apply to other device writes, including fleet staging, inactive policy changes and live source capture.

For [RC.94](HANDOFF-RC94.md), start in **Configure a BIG-IP**. Choose modules, enter the objects and review the dry run, targets and optional Git settings. Verify offline in the wizard. A lab example can exercise the model without customer files. Use the target's actual baseline to check changes to existing objects. Review the inverse and any unresolved findings before simulation sign-off. A sandbox transaction that validates and is discarded leaves committed recovery and service continuity untested.

See [RC.29 LTM qualification](RC29.md) and [RC.28 capabilities and test findings](RC28.md). **Configure a BIG-IP** now orders prerequisites and supports selected network, TLS listener and LTM changes. Simulation sign-off cannot authorize deployment.

The attended lab test on 17.5.1.6 build 0.0.25 validated a node, pool and TLS virtual server in one interactive transaction and discarded it. The Studio key-based path requires a dedicated account and verified host pin. Stop if the probe cannot establish batch isolation. The monitor walkthrough requires an existing pool. Older release descriptions describe their original scope.

## Product workflow

Use one Configure a BIG-IP entry point. Show common tasks first and keep the full searchable catalog available. Allow a virtual server, WAF policy and access profile in one change. Keep the configuration graph as the source of truth and generate both the wizard and advanced view from it.

| Step | Operator decision | Required outcome |
|---|---|---|
| Modules | Find a task or module | Show provisioned, unavailable and unknown separately for each device |
| Configure | Add objects, dependencies and intended behavior | Reusable plan with explicit references, sensitive fields represented only by secret references |
| Dry run | Choose offline only, native validation or staged rollout | Always compute an inverse or a tested restore checkpoint before any write |
| Targets | Select devices, HA groups and rollout order | Resolve exact identities and baseline fingerprints before a target-specific dry run |
| Repository | Select an approved customer connection, project, branch and path | Export locally or create a review branch and pull or merge request |
| Review | Read differences, failures, rollback and expected service behavior | Approve one exact revision and target set, never a mutable branch name |

Offline review can run without an inventory. After target selection repeat the checks for each actual version, build, partition, role and provisioned module. Unknowns must stay visible. Block all execution when any step is unsupported. Never silently omit a module.

## Proposed production architecture

The following describes future work outside the RC.27 validation build.

- Every product adapter registers a versioned schema, user tasks, dependency rules, validation coverage, readback and recovery methods, and the supported transport for each operation. Extend the catalog through discovery. An installed module is not automatically an executable adapter.
- Studio and CI use the same typed MCP tools. Separate read, dry run, prepare rollback, apply approved change, reconcile and restore. The tool server owns device access and selects an approved iControl REST operation or a bounded tmsh transaction. Do not offer shell execution, an arbitrary URL proxy, or raw deployment commands to the model.
- Keep authorization in a deterministic service. Authorize the operator and target again at execution time. Bind approval to the exact plan, configuration fingerprints, target identities, build, rollback artifact and reviewed Git commit. An edit, changed inventory, new target or stale baseline cancels approval. No LLM is required for the wizard.
- Customer-owned connections should use a GitHub App, GitLab OAuth or an equivalent scoped service identity backed by a secret manager. A URL identifies the destination. Writing needs independent authorization. Use a provider adapter for GitHub pull requests, GitLab merge requests and equivalent workflows. Never store credentials in configuration, MCP arguments, Git history or logs.
- Commit sanitized desired state, version constraints, test assertions, plan metadata and an encrypted recovery artifact reference. Keep full baselines, keys, customer traffic, reports and sensitive reverse commands in protected storage. Open a review request against a protected branch. Recompute the final plan against the merged commit and require exact authorization before apply. Support local export when no connection is configured.
- For a virtual server with WAF and APM, create prerequisites first, then prepare inactive policy changes and access configuration, validate the associations, and attach only at the approved cutover. Restore associations before removing newly created dependencies. Avoid claiming atomicity across modules or appliances. If a step fails, stop the rollout and reconcile actual device state before using verified compensating actions.
- A dedicated target agent should enforce one writer per device or HA group, deduplicate requests and record a durable execution journal. Never blindly retry an unknown outcome. Post-check actual configuration and service health, then reconcile Git through a reviewed revert if restoration was necessary. A Git revert alone cannot restore an appliance.

## Current boundary

RC.27 supports module discovery from pasted provisioning output, multi-module planning, three structured LTM changes, WAF editor handoff, local verification, plan export and a pinned lab-only MCP comparison. Other operations remain planning only. Git writes, live apply, fleet execution, licensing discovery and production recovery are pending. Each requires its own tests on qualified target builds.

Reference material

- [F5 tmsh reference](https://clouddocs.f5.com/cli/tmsh-reference/latest/)
- [F5 CLI transactions](https://clouddocs.f5.com/cli/tmsh-reference/v15/modules/cli/cli_transaction.html)
- [MCP tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [GitHub pull requests](https://docs.github.com/en/rest/pulls/pulls)
- [GitLab merge requests](https://docs.gitlab.com/user/project/merge_requests/creating_merge_requests/)
