# Independent approval provider

The [external broker](scripts/authority-service.mjs) consumes an independently operated approval and fencing service. Only the broker's transport key belongs to the broker. The provider must authenticate the broker, enforce separate custody for the observer, reviewer, disposition and coordinator keys, and verify its own retained inventory, history and target ownership. Establish these controls before enrolling a controller. A test fixture cannot establish operational custody.

## Local transport on the authority host

Serve a root-owned Unix socket at `/run/insight-approvals/provider.sock`. Protect the root-owned parent directory against group and other writes. Grant access only to the broker service identity and authenticate peer credentials. Each connection carries one compact UTF-8 JSON array followed by LF. Reply once with compact JSON without a trailing LF and close. Limit each direction to 32 KiB excluding framing. Close without a body on refusal. Each provider exchange has 850 ms, with a total broker budget of three seconds. Obtain independent approvals ahead of the exchange and reject any changed or expired scope.

~~~text
["rc75/provider", action, nonce, H(policy), data]
~~~

Spaces above are for readability. Use JavaScript JSON.stringify serialization throughout, retaining field order. H(x) is lowercase SHA-256 over the UTF-8 bytes of this serialization. Use integer Unix milliseconds and lowercase hexadecimal Ed25519 signatures over the specified UTF-8 bytes. The policy and request data follow the [RC.65 contract](RC65.md#broker-contract). Every requested action requires independent authorization. Reject unknown fields and operations, invalid epochs, revoked owners and mismatched evidence. Never sign arbitrary input.

## Lease exchanges

Preflight requires a live response from the independent coordinator. Verify inventory, journalDigest and the ordered pair against independently retained evidence and return the signed body string `BOUND`. This confirms the binding only. It makes no claim of a current lease or write access.

For `preflight`, `check` and `window`, nonce is a fresh UUIDv4. Return exactly `{body,at,nonce,signature}`. The coordinator signs the compact array below after validating exclusive ownership and fencing former owners. The provider must use the independently pinned policy and its own current authority state.

~~~text
["rc75/lease",action,nonce,H(policy),H(data),body,at]
~~~

The timestamp must fall between dispatch and receipt and be at most five seconds old. Synchronize clocks. The provider socket and broker run on the same authority host.

- `check` binds epoch, challenge and evidence. Return a body with epoch, exclusive, ownersFenced and independentCustody.
- `window` binds controller, adapter, inventory, journalDigest, previousEvidence, challenge and evidence. Return a body with epoch, since, expires, exclusive, formerOwnersFenced and independentCustody. Require a fresh epoch after the independent archive timestamp. The lease lasts at most five minutes.

All three flags in each body must be true. The broker validates the coordinator signature before forwarding the body. It requires fresh signed checks around a decision and fresh signed windows before and after a prospective review.

## Retirement handoff in RC.86

Before attestation the controller sends `prepare` with a null nonce and exactly `{observation,inventory}`. The observation excludes archived diagnostics. The provider returns only the JSON string `"WAITING"` or `"READY"` under the existing authenticated relay. Neither result is a lease, signature over the observation, or permission to change a device. Poll only after authenticated WAITING, every 500 ms. Stop before 50 seconds from inspection start. The original 60-second limit includes signature collection. A timeout or unexpected response ends this attempt.

## Prospective review handoff in RC.86

Only after retirement has been recorded, the controller can send `prepareReview` with a null provider nonce and exactly `{binding,samples,started,finished}`. The binding matches the window request. The two sample digests must be distinct and reproduce the new evidence digest with the inventory, journal, challenge and timestamps. Only the authority adds the archived receipt to the provider request. It rechecks the receipt after the reply. The same WAITING and READY rules apply. Before proof collection the controller must obtain a fresh signed window for this binding. The final review preserves both holds.

## Signed decisions

These three actions use a null nonce and return the RC.65 body directly. The embedded challenge and evidence bind each decision. Check these against independent observations and reject any conflicting or replayed intent.

| Action | Required decision |
| --- | --- |
| attest | Compare the observation and inventory with independent evidence. Return attestation and decidedAt using the [two RC.58 signatures](lib/incident-review.mjs). |
| decide | Reconstruct the [RC.59 payload](lib/incident-retirement.mjs) from the approved request and independently retained journal and scope pairs. Require byte equality and return the disposition signature as a JSON string. The sole outcome is RETIRED_UNVERIFIED. |
| review | Independently reconstruct the [RC.64 review message](lib/requalification.mjs) using the archived receipt, both samples and the current reservation. Return grant, witness, reviewedAt and review. The scope remains review only. |

The broker [verifies the responses](lib/authority-approvals.mjs). The controller separately checks the original database and active reservation. No response clears the two quarantines or authorizes deployment. Run `node --test test/rc75-approvals.test.mjs` with Node 24 on Linux for isolated synthetic checks. Real fencing and signer custody still require independent validation.
