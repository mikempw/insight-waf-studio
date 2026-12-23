# RC.88 offline generation and MCPD comparison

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
node scripts/rc88-ve-parity.mjs --audit
node scripts/rc88-review-replay.mjs
node scripts/rc88-review-inverse.mjs
node scripts/rc88-service-removals.mjs
node --test test/rc88-*.test.mjs
python test/rc88-generator-browser.py
~~~

For an attended comparison, the original controller owner can run the following with the existing pinned inventory and private control sockets. Each command is validation-only. The prediction client emits the aggregate receipt only after both VEs match. Preserve failures separately and keep the original journal intact.

~~~sh
node scripts/rc88-predict.mjs "$anchor" "$pins" "$first" "$second" "$hypervisor"
node scripts/rc88-recheck.mjs "$anchor" "$pins" "$first" "$second" "$hypervisor" "$newPrivateDirectory" --ve-reviews
~~~
