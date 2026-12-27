# Insight BIG-IP Studio RC.93

RC.93 builds on [the RC.92 disk experiment](HANDOFF-RC92.md). The validation target remains TMOS 17.5.1.6 build 0.0.25. Production deployment is disabled.

## Why the previous disk expansion had no effect

F5 identifies [the application data volume](https://clouddocs.f5.com/cloud/public/v1/shared/disk_space.html) as the directory to expand for multiple modules. The virtual disk, free volume group extents, directory allocation, mounted filesystem size and available free blocks are distinct measurements.

The enrolled F5BIGIP2 reports 26,128,384 KiB allocated to `/appdata`. The mounted filesystem contains 6,429,463 blocks of 4,096 bytes, or 25,717,852 KiB. The whole MiB count is 25,115. This is exactly the limit reported on all 12 failed requests. The 40,156 MiB of unused volume group capacity was outside that filesystem. The 28,138 MB requirement exceeds the measured limit by 3,023 MB.

Run the attended controller with the same paired session as RC.92 and `--appdata`. This operation reads both volumes, compares the saved files and repeats the existing 18 resource requests under validation and discard. An observed HOLD deliberately returns exit 1. No raw configuration or secret belongs in a published receipt.
