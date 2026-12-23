# RC.7 · Policy rules and replay comparisons

Use Studio 1.0.0-rc.7 with Replay 0.11.0. Rebuild Studio and the separate live controller from the same checkout. Keep your existing configuration and recovery records. The [release checks](RELEASE-CHECKS.md) describe the test environment and appliance work still open.

## Try it in the wizard

1. Choose **Try a guided example** and advance to **Protection**. Open **Request and signature rules**.
2. Select **HTTP headers → Add rule**. Enter `X-Order`, set **Required** to **Yes** and save.
3. Select **Violation actions → Add rule**. Choose `VIOL_MANDATORY_HEADER`, set **Alarm** and **Block** to **Yes** and save. Confirm the policy uses blocking mode.
4. In **Test**, load the [two synthetic requests](samples/rc7-headers.ndjson). Select **Run local replay**. The first request lacks the required header. The draft should show one new block flag. The second request includes the header and should show no change.
5. Filter by **New block flag**. Inspect the added check, then download the report or return to Protection. Editing the draft invalidates its comparison.

The four built-in Orders requests have no header inventory. Use the linked sample for this exercise. A missing header inventory requires review. An empty array states that no headers were present in the supplied inventory.

## What the guided editor covers

| Area | Guided changes | Local estimates |
| --- | --- | --- |
| HTTP headers | Required, repetition, masking and signature inspection | Missing required headers and repeated explicit names |
| Query parameters | Global named user input, empty and repeated values, maximum length, sensitivity, staging and signatures | Empty or repeated values and maximum length for simple unencoded query strings |
| File types | Allow, stage and set URL, query string and POST size limits | Exact extensions and explicit length limits in UTF-8 bytes |
| HTTP URLs | Add an exact HTTPS path or edit an existing rule, allowed state, required body, uploads, signatures and staging | Explicit denial and required POST body, plus existing JSON routing |
| Cookies | Enforcement, Secure, HTTP only, masking, signatures and staging | Use the VE to validate cookie behavior |
| Signatures and sets | Adjust existing signature overrides, staging and set actions | Use the VE for signature evaluation |
| Violation actions | Add or edit learn, alarm and block overrides from the 105-name catalog | Compare explicit actions for triggered checks, even when the block outcome is unchanged |

The editor preserves fields it does not change. **Inherit** removes an explicit property. A template or another rule can still supply a value. Referenced collections, delete directives and other parameter scopes require separate review. XML editing retains the previous release's limited field support. The [F5 17.1 schema](https://clouddocs.f5.com/products/waf-declarative-policy/schema_v17_1.html) and [violation catalog](https://clouddocs.f5.com/products/waf-declarative-policy/violation_v17_1.html) are the field references. Validate imports and effective settings on your target build.

Local replay runs in a temporary browser worker. Use a HAR, JSON array or NDJSON. Include a `headers` array of name and value pairs for header checks. Redact values while preserving names and repetitions. For an empty POST body supply an explicit empty string. File type matching uses the final extension. Query analysis skips ambiguous encodings. Local estimates cover a subset of explicit rules. Inherited behavior, full method semantics, custom decoding and checks outside this model need VE testing. Live capture retains the existing privacy restrictions, including skipping queries.

## Read the differences

Local results group new and lost block flags, changes in findings, review cases and unchanged outcomes. Select a group to see its requests. The summary counts each reason at most once per case. Local downloads include added and removed trigger names, explicit action changes, policy digests and example case numbers. They omit request paths, header values, query text and bodies.

For [guided sandbox replay](GUIDED-REPLAY.md), compare the original with the source observation first. A mismatched original prevents a reliable conclusion about the draft. The controller reports differences in the observed WAF decision, simulator backend, request integrity, receipt count, status, selected headers and response body. The wizard groups these differences and keeps the controller verdict, coverage, cleanup and restoration findings visible. A lost block or new denial warrants investigation. The observed outcome alone cannot establish intent.

A changed violation can accompany the same decision. **PASS** addresses the observed behavior and required coverage checks. It does not certify identical rule evaluation. Missing evidence, invalid baseline behavior or unresolved recovery requires investigation. The sandbox download includes the approved route and device labels. Treat it as internal configuration information.

## Optional violation names

New managed labs using the example configuration select the [sandbox evidence rule with violation names](replay/irules/sandbox-evidence-violations.tcl.in) through `sandbox.provisioning.violation_names`. It uses [ASM::violation names](https://clouddocs.f5.com/api/irules/ASM__violation.html) on the VE. The controller accepts up to four unique recognized codes per lane. Unsupported names, errors, oversized lists and legacy evidence produce an unavailable list. An empty list means the engine reported zero names. A comparison requires complete lists for both lanes. Raw violation details and matched values stay out of the report.

Existing RC.6 registrations keep their original evidence rule when the setting is absent. Leave it unchanged on an established managed VE. Changing the template changes the ownership digest and blocks setup. To evaluate the additional evidence, use a fresh isolated registration with a separate marker directory and owner ID. For manually managed labs, review the new rule, render the private encryptor pool and update the exact rule pin under your change process. Enable and validate ASM iRule events for both policies. Neither the new rule nor the replay simulator belongs on a production virtual.

## Release roadmap

| Release | Scope |
| --- | --- |
| RC.5 | Production capture safeguards, preflight checks, HA awareness and emergency recovery |
| RC.6 | Automated sandbox provisioning and real appliance compatibility |
| RC.7 | Expanded policy support and intelligent replay comparisons |
| RC.8 | Enterprise authentication, auditing, secrets and reporting |
| RC.9 | Performance testing, failure testing and security review |
| 1.0 GA | Qualified appliance compatibility, signed distribution and validated operational recovery |

These are release targets. Real appliance compatibility and operational recovery still require qualification.
