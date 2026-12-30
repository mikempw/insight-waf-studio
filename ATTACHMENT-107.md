# Fixed iRule attachment in Studio 1.07

This adapter handles one existing HTTP virtual server and one existing return-only iRule. It requires the two recorded attachment and recovery trials, an enabled wizard selection and a fresh review on the enrolled target. A passing synthetic test cannot enable it.

## Before review

Use a standalone VE on TMOS 17.5.1.6 build 0.0.25 with LTM and either ASM or APM at nominal level. All other modules must be unprovisioned. Complete any outstanding rollback first. Studio blocks attaching on top of a retained receipt because a later detach can change the timestamp that receipt expects.

Enroll the service at `198.18.77.3` with the expected HTTP body `A` before and after the change. The controller must be able to reach port 80 from the allowed subnet. Studio holds its lock until it has checked 16 HTTP responses after detachment and read the inventory again.

The existing listener must be `/Common/qa_vip`, with no rules, TCP and HTTP profiles only, destination `198.18.77.3:80`, source `198.18.77.0/29`, pool `/Common/qa_origin`, automap and the enabled `/Common/qa_client` VLAN. Studio accepts the named HTTP port as well as 80. If `serverssl-use-sni` is present it must be disabled. Unknown listener settings stop the review. The existing `/Common/qa_rule` must contain only `when HTTP_REQUEST { return }`. Other references to that rule or ambiguous object names also stop the review.

## What changes

The forward operation attaches that one rule. Studio validates the forward operation and the combined attach and detach sequence through MCPD. After applying the change, Studio checks the live inventory and validates the inverse against the actual attached state before retention. It checks the inverse again before committing rollback.

Rollback runs `modify ltm virtual /Common/qa_vip rules none`. The original listener had no rules. The listener, pool and detached rule remain on the VE. The adapter never creates those objects or edits Tcl.

## How Studio verifies rollback

TMOS can advance the listener's `last-modified-time` on both attach and detach. Studio records the original value during inspection, binds it to the reviewed plan and carries it in the controller journal for a later rollback session. The journal also holds the original raw inventory fingerprints and, after deployment, the retained fingerprints.

Studio requires an exact match to the retained state before an independent rollback. It reads the listener and rule directly and compares them with the recursive inventory. It also checks the scoped LTM listing, saved configuration files, network inventory and module profile. To reproduce the original fingerprints, Studio removes only the exact expected attachment when present and substitutes the recorded timestamp on this listener in memory. It never writes a timestamp to the appliance. Other timestamps, creation metadata, sibling objects and unrelated bytes must match. If the timestamp was absent, it must remain absent.

After detachment, Studio confirms that no rule remains attached, reconstructs and checks both original fingerprints and verifies a stable raw snapshot. A mismatch stops confirmation. Preserve the journal and investigate the changed inventory before further work.

The paired trials apply only to the fixed isolated service. They do not qualify custom iRules, arbitrary listeners, HA behavior or delivery on every packaged platform.
