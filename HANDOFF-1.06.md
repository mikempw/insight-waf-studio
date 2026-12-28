# Insight BIG-IP Studio 1.06

Studio displays **1.06**. Node, Compose and Helm use **1.0.6**. Both JavaScript dependency locks retain the 1.0 dependency tree. The Rust validation engine and historical appliance observations keep their own versions.

## Run Studio

Use the [connected operator guide](STUDIO-DEPLOYMENT.md) for Windows x64, Linux x86-64 and Docker on Linux amd64. The Linux archive extracts into `Studio-Operator-1.06`. The Windows ZIP extracts into `Insight Studio`. Check **Deployment status** for the local Temporal worker. Preserve the private controller and enrollment directories when updating an installation. Never reuse an active controller home from a second process.

For a disconnected workstation use the [standalone offline editor](STUDIO-OFFLINE.md). It checks modeled changes and cannot authorize an appliance write.

## Verify the build

Run these commands from the repository root with Node 24.18.0. Use a new output filename if the standalone artifact already exists.

```sh
node --test test/release-version.test.mjs test/rc73-readiness.test.mjs test/plan-qualification.test.mjs
node scripts/rc88-offline-build.mjs Studio-Offline-1.06.mjs
```

Compare the build digest with [the published offline digest](STUDIO-OFFLINE.md#start-the-offline-editor). Follow [the connected package build instructions](STUDIO-DEPLOYMENT.md#rebuild-the-packages) for the native verifier, Temporal Server and PostgreSQL prerequisites.

## Evidence

The [1.0 qualification record](MCP-QUALIFICATION.md) and [earlier handoff](HANDOFF-1.0.md) describe measured cases on standalone TMOS 17.5.1.6 build 0.0.25. Check the build, operation, module profile and transport in each record before applying the result to a new deployment. A version change alone does not establish device compatibility. The connected operator requires a fresh review and verified inverse for the enrolled target.
