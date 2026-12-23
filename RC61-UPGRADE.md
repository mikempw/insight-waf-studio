# RC.61 identity, audit and Git upgrade drill

**Passed on WSL, Node 24.18.0.** The test upgraded the RC.59 service at `fecab84f6b218803c49f0fad524e566230fa2206` to the RC.61 development branch. The checkout still identified its package as `1.0.0-rc.60` at test time.

From the repository root run `node test/rc61-upgrade.mjs`. This standalone test requires Linux, Node 24, Git history containing the pinned commit, tar, installed candidate dependencies and an offline npm cache for the older release. It starts temporary loopback servers and creates a disposable local Git checkout. It requires no customer accounts or external services.

## Observed behavior

1. The prior release saved a synthetic policy with a named administrator. The test retained a cold backup and an audit head outside the data directory. The upgrade preserved the policy hash, audit evidence and device write hold. The previous session received HTTP 401.
2. Changing the active administrator to an analyst invalidated the current session and prevented another login until restart. Restoring the role briefly failed to revive the old session. A separate auditor observed the denial. A second administrator remained configured throughout the drill.
3. With the newer audit checkpoint in place, the old backup failed startup specifically because it lacked the trusted event. Its audit database stayed byte-identical. The current volume restarted and accepted the analyst's fresh login. Audit access returned HTTP 403 and the auditor saw the denied operation attributed to the analyst.
4. A local Git receipt bound the synthetic policy hash to an unchanged review base. A replacement commit with the same tree failed verification against the pinned review ID. Restoring the original branch passed verification with deployment disabled. Advancing the base then invalidated the receipt.

## Scope

The test supplies the expected origin and Host directly to the loopback service. It exercises named account checks without a live TLS gateway or organizational identity provider. The Git CLI runs locally as a separate control. Hosted branch protection, independent checkpoint custody, off-host restoration and appliance behavior remain outside this result.
