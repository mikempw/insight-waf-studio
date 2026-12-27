# Insight BIG-IP Studio RC.92

RC.92 continues the [RC.91 paired comparison](HANDOFF-RC91.md) on TMOS 17.5.1.6 build 0.0.25. Existing MCPD outcomes remain attributed to their original runs. The validation engine has its own pinned version.

Run `node scripts/rc82-preflight.mjs` on the enrolled controller before any lab work. A HOLD response does not authorize configuration writes. Preserve the original journal, checkpoints and recovery records. The two VEs remain subject to the existing recovery checks.
