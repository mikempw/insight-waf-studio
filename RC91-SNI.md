# RC.91 TLS profiles and server names

## Try it locally

Open **Configuration merge** and expand **Compare TLS profiles by server name (SNI)**. Start with **Client connection** and one default profile. Verify the example, open **Trace a request** and change **TLS server name (SNI)** to `api.example.invalid` while leaving **HTTP hostname** at `shop.example.invalid`. Studio compares the requested TLS name with the configured client-side names. Clear the TLS field to simulate an unspecified name. The HTTP hostname never fills that field.

The trace compares literal DNS names only. A wildcard, repeated name, incomplete parent chain or ambiguous attachment can prevent a unique comparison. A match describes declared configuration. Studio has no evidence of a handshake, certificate selection, certificate validity, upstream SNI transmission or actual delivery to an application.

## Paired verification

The original two VEs ran 17.5.1.6 build 0.0.25 with ASM + LTM and APM + LTM respectively. They received identical synthetic proposals for verify-merge. Their provisioned modules differed. Neither VE had both APM and ASM provisioned together. All recorded checks were validation-only. The controller checked monitored inventory before and after each run.

| Per VE | Accepted | MCPD rejected |
| --- | ---: | ---: |
| [Client, server and bridged profiles](test/rc91-ve-matrix-sni.json) | 55 | 41 |
| [HTTPS with access and WAF variations](test/rc91-ve-matrix-tlsstack.json) | 9 | 55 |
| [Standard logout customization](test/rc91-ve-matrix-tlsfix.json) | 8 | 24 |
| [Names and inheritance](test/rc91-ve-matrix-hostnames.json) | 19 | 33 |
| [Named and unnamed parents](test/rc91-ve-matrix-tlsparent.json) | 17 | 7 |
| [Order and transport controls](test/rc91-ve-matrix-tlssequence.json) | 16 | 4 |

The wizard offers the first 192 examples. Each of the 120 refusals links to a separate proposal accepted on both profiles. The comparison preserves the original input and its findings. A changed declaration, profile or baseline loses the exact comparison. The remaining 96 cases isolate rules for the validator.

### Findings and remedies

- With multiple TLS profiles on the same side, designate one default. The missing-default codes differed by side. The client case produced `0107149c`, the server case `0107180b`. Two defaults produced `01071809`.
- Check the effective settings after inheritance. Requiring SNI on a non-default profile produced `0107150a`, including single and detached profiles. Both devices accepted an unnamed required default by itself.
- Declare the client SSL parent before its children. In four otherwise identical pairs, putting that parent last produced `010717e2`. Moving it ahead of the children resolved every pair, with and without HTTP or automap. Server-side controls passed in both orders. Changing only the name or making the late parent optional did not correct the client examples.
- The two VEs rejected repeated client names even when they differed by letter case. They accepted the same repeated names on server profiles. Studio keeps ambiguity visible and does not assume a unique upstream selection.
- Both VEs rejected a trailing dot, an underscore, an empty label, a leading hyphen and wildcards in the middle of a name in these fixtures. They accepted a leading wildcard, a short name and an IPv4-shaped profile value. The optional trace input accepts a literal DNS hostname.
- A missing pool caused both VEs to reject the same HTTPS service with different diagnostics. The ASM profile returned `01020036` and the APM profile returned `01020056`. Restore the pool reference and retest.
- Changing just the logout customization source from modern to standard made eight access-policy declarations valid per VE. Other faults still required their own corrections. These policies deliberately end in Deny. The experiment did not attempt authentication or demonstrate WAF enforcement.

## Staged commands and undo

Both VEs accepted 15 and rejected 13 of the [28 staged sequences](test/rc91-ve-tlsorder.json). The rejected batches included an inherited requirement with no default, two defaults, and deletion of an attached profile or parent. Studio now checks the effective settings on each side. The two devices accepted repeated server names and rejected repeated client names.

Each VE accepted both the generated and supplied cleanup order as part of a single disposable transaction. Each also accepted a batch which deleted the parent first but eventually deleted the children. This does not make the parent-first sequence safe as separate commands. Studio rejects that standalone undo. Remove the listener before the attached profiles and the children before their parent.

A batch leaving only the parent profile also passed on both VEs. Studio withholds automatic recovery for that remaining object. A separately supplied delete of the exact new parent restores the modeled baseline. The regression checks omit each of the six generated deletes in turn and require a blocked result for each omission.

The [frozen command forecasts](test/rc91-tlsorder-plan.json) and six merge plans preserve the predictions from before the paired checks. The revised forecasts replay known cases. These results do not establish accuracy on previously unseen inputs.

## Reproduce

Use the pinned Node and Rust toolchains from the project workflow. The following commands replay recorded outputs locally. They never submit new proposals to an appliance.

```sh
node scripts/rc91-matrix.mjs --wasm sni tlsstack tlsfix hostnames tlsparent tlssequence
node --test test/rc91-sni*.test.mjs test/rc91-tlsorder*.test.mjs test/rc91-probes-replay.test.mjs
```

The [original recovery reviews](RC91-RECOVERY-REVIEWS.md) and both recovery holds are unchanged. Neither validation-only acceptance nor a modeled inverse proves committed restoration, HA continuity or runtime behavior under TMM.
