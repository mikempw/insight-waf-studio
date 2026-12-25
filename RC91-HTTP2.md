# RC.91 HTTP/2, TLS and connection reuse

In **Configuration merge**, open **Compare HTTP/2, OneConnect and TLS profiles**. Choose the TLS direction and an example. The diagram separates client and server settings. Start with a dedicated client SSL profile and compare the same listener with inherited renegotiation. Use **Trace a request** to see the declared profile attachments. For a rejected configuration, compare the proposed alternative before editing the original.

## Appliance observations

The two original VEs reported TMOS 17.5.1.6 build 0.0.25, one provisioned with ASM and LTM and the other with APM and LTM. The probes used fixed synthetic proposals, validation-only operations and before/after inventory checks. Neither VE committed a proposal.

| Set per VE | Accepted | MCPD rejected | Syntax rejected |
| --- | ---: | ---: | ---: |
| [HTTP profiles and TLS directions](test/rc91-ve-matrix-h2.json) | 28 | 66 | 20 |
| [Transport and context controls](test/rc91-ve-matrix-h2mode.json) | 15 | 25 | 24 |
| [Router and custom HTTP profiles](test/rc91-ve-matrix-h2router.json) | 20 | 44 | 0 |
| [Isolated transports and parent chains](test/rc91-ve-matrix-h2extra.json) | 19 | 27 | 0 |

Across 288 proposals per profile the frozen engines had 89 strict passes per VE that the appliances rejected. After correction, 73 strict passes and 195 strict failures per profile agreed with the devices. Of the remaining 20 reviews, nine were accepted by the appliance and eleven were rejected. Studio keeps a review blocked even if its forward advisory agrees with an acceptance. These are results on a known test set.

The wizard includes the first and third sets. Both VEs accepted 48 of those 178 declarations. Each of the 130 rejected examples has a separate comparison that both VEs accepted. Changing the original input invalidates the exact comparison. The controller checks the baseline, proposal, module profile, version and build before showing a recorded result.

The [first forecast](test/rc91-h2-merge-plan.json) let 48 cases through on each profile that failed appliance verification. Four additional cases on each profile had no forward forecast because offline rollback generation failed. The [controls](test/rc91-h2mode-merge-plan.json) and [router tests](test/rc91-h2router-merge-plan.json) preserve separate predictions made before their respective trials.

- In these HTTP/2 examples, the VEs accepted a dedicated client SSL profile with renegotiation disabled. A parent profile with the same explicit setting also worked. A built-in client SSL profile, inherited stock settings and explicit renegotiation produced `01070734`. Attaching only server SSL did not fix client TLS.
- Both VEs accepted the tested combination of HTTP on both sides and HTTP/2 on the client with dedicated client SSL. Removing HTTP, limiting HTTP to one side or moving HTTP/2 to the server side alone resulted in a refusal in this set.
- One-sided OneConnect produced `01070288` in the first set. Both VEs accepted a listener with OneConnect and no HTTP or HTTP/2 profiles. A successful configuration check does not demonstrate connection reuse.
- The cleartext HTTP and FastL4 control passed on both VEs. Adding the dedicated client TLS profile to that control produced `01070734` on both. Studio retains a review for this transport combination.
- The VEs rejected the virtual server property `http-mrf-routing` at the syntax stage. [F5's virtual server documentation](https://clouddocs.f5.com/products/orchestration/ansible/devel/modules/bigip_virtual_server_module.html) describes the HTTP MRF Router option as a profile attachment. Both VEs accepted `/Common/httprouter { context all }` with HTTP. With a dedicated client SSL profile and renegotiation disabled, they also accepted the router with client-side HTTP/2. The router with OneConnect or HTTP/2 on both sides produced `01070734` in these fixtures. The alternative may remove HTTP/2 or OneConnect. Check those differences against the service requirements.

- The cleartext UDP control with OneConnect produced `01070096`. Both appliances accepted the otherwise equivalent control with both TLS profiles attached. Do not infer HTTP reuse or TLS negotiation on that transport from the parser result.
- In the [HTTP inheritance cases](test/rc91-h2extra-merge-plan.json), both declaration orders worked for the plain HTTP examples. The generated inverse deletes the listener before the child profile and the child before the parent.

## Transactions and recovery

[Each VE received 41 disposable TMSH batches](test/rc91-ve-gateway.json). Each accepted ten, rejected 23 at MCPD, and stopped eight at the command parser. The receipt stores these stops as `UNCLASSIFIED` with the command ordinal and `SYNTAX`. Those eight never reached MCPD. The [frozen transaction plan](test/rc91-gateway-plan.json) had 20 unknown forecasts and 16 incorrect ones per VE. The revised checks reproduce the terminal outcomes, including the exact command for each syntax stop.

Removing a TLS profile from under a listener that still needs it failed. Deleting the profile first and then cleaning up the entire service passed as a single staged batch. Used separately as an inverse, the same order failed. The tested undo removes the listener before the TLS profile and the pool before its node. All four single omissions kept rollback blocked.

Another accepted batch left the new client SSL profile in place. Studio tracks that remaining object and generates its exact deletion. The transaction acceptance alone cannot demonstrate restoration.

## Replay

Use the project's Node and Rust toolchains. The following checks replay the recorded results locally without a device.

```sh
node scripts/rc91-matrix.mjs --wasm h2 h2mode h2router
node --test test/rc91-h2*.test.mjs test/rc91-gateway*.test.mjs test/rc91-probes-replay.test.mjs
```

A trace describes the declared profiles only. Neither profile inspection nor verification of a staged transaction tests ALPN, negotiation, certificate validity, TMM delivery, application behavior or live restoration. The controller still holds both recovery incidents. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) remain separate from these trials.
