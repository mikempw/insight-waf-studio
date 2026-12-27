# Insight BIG-IP Studio RC.93

RC.93 builds on [the RC.92 disk experiment](HANDOFF-RC92.md). The validation target remains TMOS 17.5.1.6 build 0.0.25. Production deployment is disabled.

## Why the previous disk expansion had no effect

F5 identifies [the application data volume](https://clouddocs.f5.com/cloud/public/v1/shared/disk_space.html) as the directory to expand for multiple modules. The virtual disk, free volume group extents, directory allocation, mounted filesystem size and available free blocks are distinct measurements.

The enrolled F5BIGIP2 reports 26,128,384 KiB allocated to `/appdata`. The mounted filesystem contains 6,429,463 blocks of 4,096 bytes, or 25,717,852 KiB. The whole MiB count is 25,115. This is exactly the limit reported on all 12 failed requests. The 40,156 MiB of unused volume group capacity was outside that filesystem. The 28,138 MB requirement exceeds the measured limit by 3,023 MB.

Run the attended controller with the same paired session as RC.92 and `--appdata`. This operation reads both volumes, compares the saved files and repeats the existing 18 resource requests under validation and discard. An observed HOLD deliberately returns exit 1. No raw configuration or secret belongs in a published receipt.

## Replay the paired results

On 27 December 2026 between 01:40:08 and 01:43:30 UTC, both VEs repeated the 18 resource requests from RC.92. F5BIGIP1 reported 63,501 whole MiB on its application filesystem. Its six validation-only requests were accepted and discarded. F5BIGIP2 rejected all twelve requests. The [paired MCPD receipt](test/rc93-ve-appdata.json) and [twelve numeric disk diagnostics](test/rc93-ve-limits.json) retain the original outcomes. The code `01071008:3` alone cannot establish a disk failure.

Run `node scripts/rc93-volume-review.mjs` to verify both receipt digests, compare all 18 dispositions against RC.92 and reconcile the timestamps and sizes. The live scope requires the original controller and untouched pair. Use `node --test test/rc93-appdata.test.mjs` for the offline rejection and tampering checks.

A proposed 32 GiB application volume uses 7,252 MiB of the 40,156 MiB free on the 114 GiB disk. That would leave 32,904 MiB of unallocated space before other changes. This is a sizing calculation. The filesystem overhead and the accepted provisioning combinations must be measured again after restart.

## Recovery boundary

The enrolled controller returned two open incidents, two absent historical recovery plans and one missing authority pair and challenge. The local reservation does not fence other management writers. Both original journals and all recovery references remain intact. A scoped maintenance trial requires a verified return point. A changed allocation, a matching saved file or a discarded transaction cannot establish committed service restoration.
