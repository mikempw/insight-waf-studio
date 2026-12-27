# Studio 1.0 qualification record

Studio registers 40 controller tools and one standalone offline tool. A tool can operate on local data, a VE, or a separate Replay controller. The table describes the required environment. The paired observations record only measured cases.

| Operations | Count | What a pass requires |
| --- | ---: | --- |
| Setup status, device inventory, disconnect and forget | 4 | Session isolation, correct inventory, durable storage and no credential leakage |
| Probe, connect, list and compatibility | 4 | Pinned TLS identity, authenticated VE response and distinction between empty and unavailable ASM |
| Policy export, coverage, history, checkpoint, create and update previews | 6 | A populated ASM device, matching export, revisions and findings. Preview gives no authority to import. |
| Saved and workspace policy plan and stage | 4 | Correct plan and single-use confirmation. Staging is simulation only. |
| Sandbox status, review and test | 3 | Replay capture and complete cleanup evidence |
| Guided status, review, start, stop, run, purge, cancel, emergency and recover | 9 | Dedicated Replay controller, owned session and a matching source |
| VE status, preview and apply | 3 | Replay setup controller. Live apply is limited to recovery. |
| Trusted VE inspect and compare | 2 | Same target, current export, real validate-only forward and inverse, unchanged snapshot |
| Enrollment, status, review, deploy and rollback | 5 | Controller enrollment, authorized receipt, post-image and verified restoration on standalone VE |

Run the populated tests on a built checkout with Node 24.

```sh
node --test --test-concurrency=1 test/mcp-*.test.mjs test/studio-mcp.test.mjs test/device-flow.test.mjs test/rc45-server.test.mjs
```

The fixtures use controlled iControl responses, a loopback HTTPS Replay service and synthetic SSH and service responses. They can reproduce failure paths without modifying a device. The tests include stale snapshots, replayed receipts, missing backend evidence, invalid approvals, missing policy ownership and post-change recovery. They cannot prove live compatibility.

## Paired lab procedure

The lab controller runs in an isolated Linux checkout. Use `bash test/build-attended-lab.sh /absolute/new/qa-directory` with the locked dependencies available. This builds a separate Rust test executable that requires private, preauthenticated OpenSSH master sockets. The enrolled controller verifies the host pins before opening them. The exercise verifies the selected target, login, guest MAC and baseline. Its transport cannot open a replacement network connection. Never distribute this checkout as the operator package. Ordinary packages use the unchanged key-based verifier.

The authenticated lab runner passes the existing enrolled inventory binding, session sockets and known hosts file to `checkPair` in `test/attended-lab.mjs`. The comparison uses the same MCP lab child, native rules, TMSH validation and rollback checks as Studio. Temporary live deployments use the attended, isolated controller and its fixed proposals, one target at a time. A completed exercise must return to its starting configuration and restore host connectivity. No configuration export, credential or appliance identity belongs in this record.
