# RC.88 paired incident review

In Studio, open Change verification, Qualification, Show VE reviews and Review sandbox holds. Run the controller commands from this checkout on the original Linux or WSL controller as its journal owner with Node 24 and util-linux flock. The web container has no access to the attended host's journal or SSH sessions.

## Check without making a decision

~~~sh
node scripts/rc88-incidents.mjs check
~~~

Exit 1 reports an inspected hold. Exit 2 means the result is incomplete. No exit status grants deployment permission.

RC.91 uses the enrolled Studio operator by default. The check reads the protected controller records and releases the local reservation. Run the [paired sandbox trial](RC91-SANDBOX-RECOVERY.md#requalify-with-one-studio-operator) without a second reviewer.

## Optional enterprise incident disposition

For a separately managed archive, run `node scripts/rc88-incidents.mjs check --enterprise` or `node scripts/rc88-admission.mjs --enterprise`. Only this workflow uses the following broker results and retirement procedure.

| Result | Meaning and response |
| --- | --- |
| CONTROLLER_BUSY | Another process owns the local lock. Let the current operation finish and repeat the read-only check. |
| ORIGINAL_CONTROLLER_UNCONFIRMED | Verify the original owner, journal, retained archive, permissions and controller state. Never substitute an empty journal. |
| SAMPLED_AND_RELEASED | Studio held the original journal directory during the check. The lock ended with that check. |
| INSTALLED_AUTHORITY_UNCONFIRMED | Verify the installed trust policy, local broker endpoint and independently retained inventory and incident history. |
| BOUND_ONLY_EXTERNAL_EXCLUSION_REQUIRED | The installed broker authenticated a preflight for this pair. Preflight cannot certify that all management paths are restricted. |
| NOT_CHECKED | The archive could not be queried. This provides no evidence of absence. |
| ARCHIVE_WITHOUT_LOCAL_DISPOSITION | An authenticated remote record lacks its local counterpart. Stop and reconcile both stores independently. |
| ARCHIVE_MATCH_ONLY_FRESH_REVIEW_REQUIRED | Both stores agree on an unverified retirement. Separate prospective review remains necessary. |

All attended VE MCP tools share a nonblocking exclusive Linux file lock on the private journal directory. The controller retains the open descriptor across observation, signature collection, archive readback and the final journal decision. The lock ends on process exit. The existing SQLite transaction guards and durable interrupted-operation holds remain in force. An unrelated administrator, service or console can ignore an advisory lock. Follow the [operator procedure](RC88-ADMIN.md) for separate custody and externally enforced exclusion across both VEs.

## Record a reviewed retirement

Use only after reconciling both stores, establishing exclusive management access, confirming the original historical baseline and arranging the independent approvals in [RC.76](RC76.md). A disagreement with the historical baseline requires investigation before retirement. A stable new baseline cannot supply a missing historical match.

Use the approved inventory digest and the three original authenticated control sockets in [the RC.58 order](RC58.md). Keep all material outside the repository. This command requests one paired disposition through the fixed MCP tool. It never takes keys, commands, a replacement controller or a release switch.

~~~sh
node scripts/rc88-incidents.mjs retire-unverified "$INVENTORY_SHA256" "$PINS" "$PRIMARY" "$SECONDARY" "$HYPERVISOR"
~~~

The tool obtains its own fresh paired observation and verifies the current writer lease repeatedly. Studio requires authenticated readback of the exact independently archived receipt before committing the local record. A transport failure could leave a remote record alone. If the result is uncertain, do not retry the decision. Run the read-only check and reconcile the independent archive and local journal.

RETIRED_UNVERIFIED records the lost evidence and keeps both quarantines. Neither this outcome nor a successful local restore certifies a service recovery. A separately approved admission and supervised trial must prove the effective change, rollback, service restoration and failure handling on the exact profile.
