# RC.88 offline generation and MCPD comparison

[RC.88 offline review results](RC88-REVIEW-RECHECK.md) cover 887 paired observations, 73 recovery entries and 3,262 fresh validation-only checks.

[First run on both VEs](RC88-VE-CHECKS.md) cover 2,706 configuration merges and 324 TMSH checks.

## Paired validation of all 73 review entries

Open **Change verification → Qualification → Show VE reviews**. Expand a case and choose **Open this offline review**. You can also start from **Configuration → Configuration merge (.conf) → Work through a configuration that needs review**. Choose a case and expand **Both VE results**. The [case ledger](RC88-REVIEW-RESULTS.md) also lists every original profile, both outcomes and the proposed offline action.

Both BIG-IP VEs evaluated the same 100 inputs on 23 December 2026. Each accepted all 67 distinct inputs behind the 73 review entries, 22 distinct service alternatives and five additional corrections. Each rejected the same six negative controls with the expected MCPD codes. The [recorded paired run](test/rc88-cross-live.json) used validation-only merges, fresh temporary values for one LDAP template and unchanged-state checks. No changes were applied.

| Profile | Accepted by VE | Rejected by MCPD | Strict offline pass | Offline failure | Offline review |
| --- | ---: | ---: | ---: | ---: | ---: |
| ASM + LTM | 94 | 6 | 27 | 6 | 67 |
| APM + LTM | 94 | 6 | 31 | 6 | 63 |

Both Rust and WASM reproduced the 200 precomputed decisions. All 70 decisive predictions agreed with the observed result. The remaining 130 cases were held for review. A lookup of an already observed declaration is separate from a prediction on an unseen input. Twenty-one review entries lacked their original module mix on either VE. Neither accepting a declaration while its module is inactive nor testing a template demonstrates a working service.

* For 47 service entries compare the original against an alternative. Both original and changed examples are available. Changing the defaults creates a fresh model run without inherited appliance credit.
* For 16 module dependencies check the inverse on a different provisioned model. Three credential cases show the required binding and recovery evidence without collecting a password.
* For four settings provide an exact current excerpt to check the inverse. Two SSLO cases support omission when nominal provisioning is confirmed. The remaining SSLO case blocks first use because removing the setting did not restore the initial state in the recorded exercise.

The original review flags continue to represent strict recovery requirements. None of these comparisons enables deployment.

## Use the editor

Open **Change verification → Configuration → Configuration merge (.conf)**. Use **Build an LTM configuration offline** for a two-node pool and TCP virtual server, a single node, an LTM DNS profile or a missing-parent example. No export is needed. Generation starts from a synthetic ASM + LTM profile. Confirm replacement if the editor contains work. Edits to the generator take effect when you regenerate.

For an existing proposal, choose **Use a modeled lab baseline** to replay one of 18 provisioning profiles. The base contains a placeholder hostname and the supported provisioning markers. It omits the SSLO and iRules LX markers and all customer objects. If actual object names, existing references, defaults or previous values matter, load the original configuration. A modeled proposal download is for editing. It does not authorize deployment.

Try **Compare rejected LTM configurations and repairs**. Run the original, inspect the reported failure, then choose **Check correction offline**. Six originals link to five distinct corrected declarations. Two use the same repair.

## What was measured on TMOS 17.5.1.6 build 0.0.25

The [paired observation](test/rc88-predictions-live.json) contains 22 validation-only checks. The [repeat observation](test/rc88-predictions-repeat.json) reproduced all 22 outcomes after tightening input and inverse digest checks. Each VE rejected six original LTM declarations and accepted five repairs. The native offline engine forecast each outcome before comparison. Expected error identifiers came from earlier lab observations. The browser and CLI use the same Rust model. Their agreement tests implementation consistency. The CLI trial includes a version header in its synthetic base. The editor supplies the target version explicitly.

The [archive audit](test/rc88-validator-audit.json) covers distinct declarations by build and module profile. Replaying the archive does not contact a device.

| Recorded VE outcome | Strict pass | Strict failure | Review |
| --- | ---: | ---: | ---: |
| Accepted | 993 | 0 | 73 |
| MCPD rejection | 0 | 87 | 172 |
| Syntax rejection | 0 | 33 | 17 |
| Input rejection | 0 | 18 | 10 |
| Warning | 0 | 0 | 6 |

All 1,409 replayable cases blocked the deliberately wrong inverse. One additional inconclusive VE observation lacks input. Hardware is excluded. Four of the replays use credential templates, including three acceptances and one rejection. For the 1,399 literal binary outcomes, the browser can retrieve the recorded verdict by exact input, version, build, provisioning and synthetic baseline hashes. This is a lookup and cannot establish predictive accuracy on unseen inputs. Four strict passes also have a separate risk block for missing backends.

Related findings are advisory. A held-out WAF declaration failed on the appliance even though its generic opaque-object findings also appeared in accepted examples. Similarity alone can never authorize a proposal.

## The 73 reviews

All 73 have a historical acceptance. The [95 validation-only checks](test/rc88-ve-forecast.json) all succeeded across three fixed suites. These include original inputs and controls, with repeated declarations across profiles. The paired review suite covers 52 in their original provisioning and 21 under different provisioning. The two currently configured profiles are ASM + LTM and APM + LTM. A matching declaration on another profile cannot establish the behavior of a module that is absent.

* **47 service cases** have structural undo and earlier matching-profile removal observations. The reconstructed 228 delete steps follow the fixtures. The original receipts lack full command transcripts. The 18 ASM cases potentially required additional publication cleanup. Service behavior and interruption recovery remain unproven.
* **19 additional structural inverses** involve hidden state or credential templates. Object deletion alone cannot demonstrate restoration of the underlying state, bind behavior or policy publication.
* **Seven settings** lack the original values in the synthetic baseline. Studio blocks unconditional restoration from assumed defaults.

Both builds rejected 242 omitted steps, 14 wrong targets and seven unsupported restores. A structural match checks the model only. Neither VE was authorized for live writes by these results. Both controller quarantines remain active. The encrypted disk readbacks passed for both attached VM disks. No guest was restored. The local archive procedure is documented in [RC88-VM-BACKUP.md](RC88-VM-BACKUP.md).

## Reproduce offline

Use Node.js 24 on x86-64 Linux or WSL. Run the Chrome test with Playwright and the BROWSER environment variable pointing to the executable.

~~~sh
node scripts/rc88-mcpd-index.mjs --check
node scripts/rc88-cross-index.mjs
node scripts/rc88-review-ledger.mjs
node scripts/rc88-service-fixes.mjs
node scripts/rc88-ve-parity.mjs --audit
node scripts/rc88-review-replay.mjs
node scripts/rc88-review-inverse.mjs
node scripts/rc88-service-removals.mjs
node --test test/rc88-*.test.mjs
python test/rc88-generator-browser.py
python test/rc88-review-editor-browser.py
python test/rc88-settings-draft-browser.py
~~~

For an attended comparison, the original controller owner can run the following with the existing pinned inventory and private control sockets. Each command is validation-only. The prediction client emits the aggregate receipt only after both VEs match. Preserve failures separately and keep the original journal intact.

~~~sh
node scripts/rc88-predict.mjs --cross "$anchor" "$pins" "$first" "$second" "$hypervisor"
node scripts/rc88-predict.mjs "$anchor" "$pins" "$first" "$second" "$hypervisor"
node scripts/rc88-recheck.mjs "$anchor" "$pins" "$first" "$second" "$hypervisor" "$newPrivateDirectory" --ve-reviews
~~~
