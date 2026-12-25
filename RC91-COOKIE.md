# RC.91 cookie persistence

In **Change verification → Configuration merge → Compare session persistence profiles and source masks**, select **First and returning requests with cookies**. Preview an HTTP or HTTPS service and verify the file. Open **Trace a request offline**. Compare insert with rewrite and review the effect of an explicit Secure flag on a clear HTTP listener.

The trace reads profile settings only. It does not take a cookie value, simulate a persistence table, predict a backend or establish whether the client will return a cookie. HTTP and HTTPS examples differ in the client SSL attachment. No TLS handshake was tested.

## Configuration files

Two original TMOS 17.5.1.6 build 0.0.25 VEs ran fixed merge verification under the original controller. One had ASM and LTM, the other APM and LTM. All counts in the table are per appliance. The post-check reported only the allowed software update status difference. All new trials were validation-only.

| Trial | Files | Accepted | MCPD rejection | Syntax refusal | Input refusal |
| --- | ---: | ---: | ---: | ---: | ---: |
| [HTTP and HTTPS profiles](test/rc91-ve-matrix-cookieprofile.json) | 96 | 52 | 22 | 10 | 12 |
| [Hash ranges and names](test/rc91-ve-matrix-cookielimits.json) | 30 | 24 | 3 | 0 | 3 |
| [Different services and names](test/rc91-ve-matrix-cookiemore.json) | 52 | 28 | 10 | 8 | 6 |

The [initial forecasts](test/rc91-cookieprofile-plan.json) had 16 false passes and 32 abstentions across the two VEs. For these explicit stock-parent profiles, both VEs required a name for hash and passive (`01070345`) and refused mirroring on insert, passive and rewrite (`01070632`). Both refused 65536 for hash offset and length. The correction examples preserve the listener and application. Confirm what the origin actually sends before changing methods or removing an option.

The [limits forecasts](test/rc91-cookielimits-plan.json) exposed another ten false passes. Both file loaders accepted 65535 for hash offset and length, independently and together. Both rejected 65537 and the tested hash length `0008`, but accepted offset `000`. The inspector keeps noncanonical number spellings on review. Both refused names with a slash or colon (`01070703`). The tested letter-only names up to 257 characters were accepted. That is not a maximum-length claim. Names beyond the 63-character scope of the browser trace remain on review.

The [revised forecasts](https://github.com/mikempw/insight-waf-studio/commit/f5e881d535e3c0051c41e323adb67a70993e1620) for 52 additional files were committed before the [paired run](https://github.com/mikempw/insight-waf-studio/commit/99c13e8b4ff57094fe05e4f5f09f6cd51bc894e0). All 104 acceptance and refusal predictions agreed. These files changed profile names and both backend endpoints. They also included omitted parents, duplicate fields, mirroring and differently spelled flags. The earlier pre-fix plans remain in the repository.

Across all three file trials the final predictor matched 356 recorded observations on replay. Of the 208 accepted observations, 186 passed strict modeled rollback and 22 stayed on review after a structural comparison. The offline checks caught 1,040 omitted commands and 832 premature deletions. Every refusal has an accepted comparison with the same transport and listener. These counts include both device profiles.

## TMSH and recovery

In the TMSH editor, use a complete example from [the fixed command list](test/rc91-cookie-batches.mjs). The [receipt](test/rc91-ve-fpcookie.json) covers 28 exact command sequences on each appliance. The controller submitted transactions for validation and discarded them. Each appliance accepted 20 batches. The eight refusals were the following four cases on both HTTP and HTTPS.

| Diagnostic | Cause in these trials | Tested comparison |
| --- | --- | --- |
| `01070309` | Missing HTTP profile | Attach HTTP |
| `01020036` | Missing custom cookie profile | Create the referenced profile before the virtual server |
| `01070632` | Insert profile with mirroring enabled | Use insert without mirroring and reassess HA requirements |
| `01070061` | Creation and cleanup in the same fixed VLAN transaction | Validate the forward batch by itself. Test a separate inverse against the populated service |

A forward batch alone cannot prove cleanup. The offline audit explicitly tests the generated inverse against modeled state. For a profile that already exists, the original cookie name, offset and length are needed for restoration. The `rename-restore` and `rename-wrong` controls were both accepted by the VEs. The first resets the offset to 1. The second leaves it at 3. Only the first restores the supplied original model. Studio checks the inverse against the prior state and blocks the second.

## Earlier traffic

The HTTPS creation batch matches the LTM commands of the [earlier service fixture](test/rc29-network.mjs). Both VEs accepted the exact eight commands. The [RC.30 capture](test/rc30-combined-traffic.json) reports eight DNS probes and 24 HTTPS requests with two origins for a combined DNS and LTM service. It lacks a complete baseline and proposal binding. The new TMSH trial covers the LTM commands alone. No earlier reply qualifies a new custom cookie profile.

## Reproduction

Run under Node 24 with the matching native binaries. The browser walkthrough needs Python Playwright and the Chrome executable in `BROWSER`.

~~~sh
node scripts/rc91-cookie-index.mjs
node scripts/rc91-cookie-recovery.mjs --native
node scripts/rc91-cookie-audit.mjs --native
node --test test/rc91-cookie*.test.mjs
python3 test/rc91-cookieprofile-browser.py
~~~

The [73 original recovery reviews](RC91-RECOVERY-REVIEWS.md) and both appliance holds are unchanged. These observations grant no authority to deploy.
