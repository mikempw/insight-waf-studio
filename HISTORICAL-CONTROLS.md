# Historical BIG-IP correction index

Each source and control names its JSON capture in test/, module field and zero-based case index. Repeated observations remain separate. A control may use different provisioning on the same release. See [scope and recovery](RC29.md#historical-rejection-audit) before using these examples.

Rejected inputs include 271 rows with accepted merge controls, eight with discarded transaction controls and four live-only workspace observations with dry runs blocked. Six warnings have clean controls. One plugin exception remains quarantined.

| Source capture / case / index | Verdict | Corrected capture / case / index | Remedy |
|---|---|---|---|
| ltm-verdicts / waf/attached / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity. |
| ltm-verdicts / waf/no-rule / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/no-rule / 0 | name the rule qa_default, attach websecurity. |
| ltm-verdicts / waf/missing-policy / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity, declare the ASM policy. |
| ltm-verdicts / waf/inactive / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity, activate the synthetic policy. |
| ltm-verdicts / waf/missing-binding / 0 | 01020036 | ltm-corrected / repair/waf/no-rule / 0 | attach websecurity, include the ASM policy and its binding. |
| ltm-verdicts / waf/no-http / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity, include HTTP. |
| ltm-verdicts / waf/no-controls / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity, include ASM controls. |
| ltm-verdicts / waf/no-actions / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/attached / 0 | name the rule qa_default, attach websecurity, add the ASM enable action. |
| ltm-verdicts / waf/logging / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/logging / 0 | name the rule qa_default, attach websecurity. |
| ltm-verdicts / waf/missing-log / 0 | SYNTAX_REJECTED | ltm-corrected / repair/waf/logging / 0 | name the rule qa_default, attach websecurity, select the existing illegal-request log profile. |
| ltm-verdicts / service/missing-pool / 0 | 01020036 | ltm-corrected / repair/service/missing-pool / 0 | Include the referenced two-member HTTPS pool. |
| ltm-verdicts / service/duplicate-vip / 0 | 01070333 | ltm-corrected / repair/service/duplicate-vip / 0 | Keep both listeners on distinct addresses. |
| ltm-verdicts / service/duplicate-node / 0 | 0107176c | ltm-corrected / repair/service/missing-pool / 0 | Restore the second node address to match its member. |
| ltm-verdicts / service/missing-rule / 0 | 01070341 | ltm-corrected / repair/service/missing-rule / 0 | Declare and attach the HTTP request rule. |
| ltm-verdicts / service/mismatched-member / 0 | 0107003b | ltm-corrected / repair/service/missing-pool / 0 | Match the member to the declared node address. |
| ltm-verdicts / balance/weighted-least-connections-member / 0 | 0107007a | ltm-corrected / repair/balance/weighted-least-connections-member / 0 | Set positive connection limits on both members. |
| ltm-verdicts / balance/weighted-least-connections-node / 0 | 0107007b | ltm-corrected / repair/balance/weighted-least-connections-node / 0 | Set positive connection limits on both nodes. |
| ltm-verdicts / balance/invalid-method / 0 | SYNTAX_REJECTED | ltm-corrected / repair/service/missing-pool / 0 | Select round robin as a supported method. |
| ltm-verdicts / monitor/qa_missing / 0 | 01070022 | ltm-corrected / repair/service/missing-pool / 0 | Use the defined HTTPS monitor. |
| ltm-verdicts / monitor/https-5-5 / 0 | MONITOR_WARNING | ltm-corrected / repair/monitor/https-5-4 / 0 | Keep the interval at 5 and increase timeout to 16. |
| ltm-verdicts / monitor/https-5-4 / 0 | MONITOR_WARNING | ltm-corrected / repair/monitor/https-5-4 / 0 | Keep the interval at 5 and increase timeout to 16. |
| ltm-verdicts / persist/qa_missing / 0 | 01020036 | ltm-corrected / repair/service/missing-pool / 0 | Restore the cookie persistence profile. |
| ltm-verdicts / fallback/cookie / 0 | 01070397 | ltm-corrected / repair/fallback/cookie / 0 | Keep primary cookies and use source address fallback. |
| ltm-verdicts / fallback/qa_missing / 0 | 01020036 | ltm-corrected / repair/fallback/cookie / 0 | Keep primary cookies and use source address fallback. |
| ltm-verdicts / profile/tcp / 0 | 01070309 | ltm-corrected / repair/profile/tcp / 0 | Add HTTP processing for cookie persistence. |
| ltm-verdicts / profile/udp / 0 | 01070096 | ltm-corrected / repair/profile/udp / 0 | Use UDP transport and monitor without HTTP cookies. |
| ltm-verdicts / profile/wrongSide / 0 | 01070734 | ltm-corrected / repair/service/missing-pool / 0 | Bind client SSL on the client side. |
| ltm-verdicts / profile/missing / 0 | 01020036 | ltm-corrected / repair/service/missing-pool / 0 | Use the existing client SSL profile. |
| ltm-verdicts / profile/http2 / 0 | 01070734 | ltm-corrected / repair/profile/http2 / 0 | Use a dedicated client SSL profile with renegotiation disabled. |
| ltm-verdicts / profile/fast / 0 | 01070734 | ltm-corrected / repair/profile/fast / 0 | Use FastL4 alone for TCP pass-through. Remove TLS termination and cookie processing. |
| ltm-verdicts / profile/access / 0 | 01020036 | ltm-corrected / repair/profile/access / 0 | Declare an access policy and profile with explicit log settings. |
| ltm-verdicts / snat/unbound / 0 | 01071811 | ltm-corrected / repair/snat/unbound / 0 | Define and reference a two-address SNAT pool. |
| ltm-verdicts / snat/missing / 0 | 0107163f | ltm-corrected / repair/snat/unbound / 0 | Define and reference a two-address SNAT pool. |
| ltm-verdicts / member/connection-limit--1 / 0 | INPUT_REJECTED | ltm-corrected / repair/member/connection-limit--1 / 0 | Set member connection-limit to 100. |
| ltm-verdicts / member/connection-limit-4294967296 / 0 | INPUT_REJECTED | ltm-corrected / repair/member/connection-limit-4294967296 / 0 | Set member connection-limit to 4294967295. |
| ltm-verdicts / member/ratio-0 / 0 | 01070712 | ltm-corrected / repair/member/ratio-0 / 0 | Set member ratio to 1. |
| ltm-verdicts / member/ratio-65536 / 0 | 01070712 | ltm-corrected / repair/member/ratio-65536 / 0 | Set member ratio to 65535. |
| ltm-verdicts / port/65536 / 0 | SYNTAX_REJECTED | ltm-corrected / repair/port/65536 / 0 | Use the highest valid service port. |
| ltm-verdicts / source/192.0.2.1/33 / 0 | SYNTAX_REJECTED | ltm-corrected / repair/source/192.0.2.1/33 / 0 | Use the explicit aligned source 192.0.2.1/32. |
| ltm-verdicts / source/2001:db8::/64 / 0 | 0107028c | ltm-corrected / repair/source/2001:db8::/64 / 0 | Match the IPv6 source with an IPv6 listener. |
| ltm-verdicts / vlan/missing / 0 | 01070335 | ltm-corrected / repair/vlan/missing / 0 | Declare the referenced tagged VLAN. |
| ltm-variants / binding/attached / 0 | 010716d9 | ltm-corrected / repair/waf/attached / 0 | attach websecurity. |
| ltm-variants / binding/no-rule / 0 | 010716d9 | ltm-corrected / repair/waf/no-rule / 0 | attach websecurity. |
| ltm-variants / binding/missing-policy / 0 | 01020036 | ltm-corrected / repair/waf/attached / 0 | attach websecurity, declare the ASM policy. |
| ltm-variants / binding/inactive / 0 | 010716d9 | ltm-corrected / repair/waf/attached / 0 | attach websecurity, activate the synthetic policy. |
| ltm-variants / binding/no-http / 0 | 01070309 | ltm-corrected / repair/waf/attached / 0 | attach websecurity, include HTTP. |
| ltm-variants / binding/no-controls / 0 | 010716f2 | ltm-corrected / repair/waf/attached / 0 | attach websecurity, include ASM controls. |
| ltm-variants / binding/no-actions / 0 | 0107172b | ltm-corrected / repair/waf/attached / 0 | attach websecurity, add the ASM enable action. |
| ltm-variants / binding/logging / 0 | 010716d9 | ltm-corrected / repair/waf/logging / 0 | attach websecurity. |
| ltm-variants / binding/missing-log / 0 | 01020036 | ltm-corrected / repair/waf/logging / 0 | attach websecurity, select the existing illegal-request log profile. |
| ltm-variants / weighted/member-1 / 0 | 0107007a | ltm-corrected / repair/balance/weighted-least-connections-member / 0 | Set positive connection limits on both members. |
| ltm-variants / weighted/node-1 / 0 | 0107007b | ltm-corrected / repair/balance/weighted-least-connections-node / 0 | Set positive connection limits on both nodes. |
| ltm-variants / factor/001000 / 0 | 01070309 | ltm-corrected / repair/factor/001000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/001010 / 0 | 01070309 | ltm-corrected / repair/factor/001010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/001100 / 0 | 01070309 | ltm-corrected / repair/factor/001100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/001110 / 0 | 01070309 | ltm-corrected / repair/factor/001110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/011000 / 0 | 01070309 | ltm-corrected / repair/factor/011000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/011010 / 0 | 01070309 | ltm-corrected / repair/factor/011010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/011100 / 0 | 01070309 | ltm-corrected / repair/factor/011100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/011110 / 0 | 01070309 | ltm-corrected / repair/factor/011110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-variants / factor/100000 / 0 | 010716d9 | ltm-corrected / repair/factor/100000 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/100001 / 0 | 010716d9 | ltm-corrected / repair/factor/100000 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/100010 / 0 | 010716d9 | ltm-corrected / repair/factor/100010 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/100011 / 0 | 010716d9 | ltm-corrected / repair/factor/100010 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/100100 / 0 | 010716d9 | ltm-corrected / repair/factor/100100 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/100101 / 0 | 010716d9 | ltm-corrected / repair/factor/100100 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/100110 / 0 | 010716d9 | ltm-corrected / repair/factor/100110 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/100111 / 0 | 010716d9 | ltm-corrected / repair/factor/100110 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/101000 / 0 | 01070309 | ltm-corrected / repair/factor/101000 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/101001 / 0 | 010716d9 | ltm-corrected / repair/factor/101000 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/101010 / 0 | 01070309 | ltm-corrected / repair/factor/101010 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/101011 / 0 | 010716d9 | ltm-corrected / repair/factor/101010 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/101100 / 0 | 01070309 | ltm-corrected / repair/factor/101100 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/101101 / 0 | 010716d9 | ltm-corrected / repair/factor/101100 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/101110 / 0 | 01070309 | ltm-corrected / repair/factor/101110 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/101111 / 0 | 010716d9 | ltm-corrected / repair/factor/101110 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/110000 / 0 | 010716d9 | ltm-corrected / repair/factor/110000 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/110001 / 0 | 010716d9 | ltm-corrected / repair/factor/110000 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/110010 / 0 | 010716d9 | ltm-corrected / repair/factor/110010 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/110011 / 0 | 010716d9 | ltm-corrected / repair/factor/110010 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/110100 / 0 | 010716d9 | ltm-corrected / repair/factor/110100 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/110101 / 0 | 010716d9 | ltm-corrected / repair/factor/110100 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/110110 / 0 | 010716d9 | ltm-corrected / repair/factor/110110 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/110111 / 0 | 010716d9 | ltm-corrected / repair/factor/110110 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/111000 / 0 | 01070309 | ltm-corrected / repair/factor/111000 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/111001 / 0 | 010716d9 | ltm-corrected / repair/factor/111000 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/111010 / 0 | 01070309 | ltm-corrected / repair/factor/111010 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/111011 / 0 | 010716d9 | ltm-corrected / repair/factor/111010 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/111100 / 0 | 01070309 | ltm-corrected / repair/factor/111100 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/111101 / 0 | 010716d9 | ltm-corrected / repair/factor/111100 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / factor/111110 / 0 | 01070309 | ltm-corrected / repair/factor/111110 / 0 | Add websecurity and HTTP. Preserve the other switches. |
| ltm-variants / factor/111111 / 0 | 010716d9 | ltm-corrected / repair/factor/111110 / 0 | Add websecurity. Preserve the other switches. |
| ltm-variants / monitor/quorum-0 / 0 | SYNTAX_REJECTED | ltm-corrected / repair/monitor/quorum-0 / 0 | Require 1 of the two monitors. |
| ltm-variants / monitor/quorum-3 / 0 | SYNTAX_REJECTED | ltm-corrected / repair/monitor/quorum-3 / 0 | Require 2 of the two monitors. |
| ltm-variants / source-extra/192.0.2.0/0 / 0 | 0107166e | ltm-corrected / repair/source-extra/192.0.2.0/0 / 0 | Use the explicit aligned source 192.0.2.0/32. |
| ltm-variants / source-extra/192.0.2.1/24 / 0 | 0107166e | ltm-corrected / repair/source-extra/192.0.2.1/24 / 0 | Use the explicit aligned source 192.0.2.0/24. |
| ltm-variants / source-extra/192.0.2.1 / 0 | 0107028a | ltm-corrected / repair/source/192.0.2.1/33 / 0 | Use the explicit aligned source 192.0.2.1/32. |
| ltm-variants / source-extra/192.0.2.1/255.255.255.0 / 0 | 0107166e | ltm-corrected / repair/source-extra/192.0.2.1/24 / 0 | Use the explicit aligned source 192.0.2.0/24. |
| ltm-variants / source-extra/0.0.0.0/33 / 0 | SYNTAX_REJECTED | ltm-corrected / repair/source-extra/0.0.0.0/33 / 0 | Use the explicit aligned source 0.0.0.0/32. |
| ltm-variants / source-extra/2001:db8::/128 / 0 | 0107028c | ltm-corrected / repair/source-extra/2001:db8::/128 / 0 | Match the IPv6 source with an IPv6 listener. |
| ltm-variants / service-down/invalid / 0 | SYNTAX_REJECTED | ltm-corrected / repair/service-down/invalid / 0 | Use reset as the service-down action. |
| ltm-variants / node-monitor/qa_missing / 0 | 01070022 | ltm-corrected / repair/service/missing-pool / 0 | Place the https monitor on the pool with service ports. |
| ltm-variants / node-monitor/tcp / 0 | 01070588 | ltm-corrected / repair/node-monitor/tcp / 0 | Place the tcp monitor on the pool with service ports. |
| ltm-variants / node-monitor/http / 0 | 01070588 | ltm-corrected / repair/node-monitor/http / 0 | Place the http monitor on the pool with service ports. |
| ltm-variants / node-monitor/https / 0 | 01070588 | ltm-corrected / repair/service/missing-pool / 0 | Place the https monitor on the pool with service ports. |
| ltm-variants / session/invalid / 0 | SYNTAX_REJECTED | ltm-corrected / repair/session/invalid / 0 | Keep the member administratively disabled. |
| ltm-variants / state/invalid / 0 | SYNTAX_REJECTED | ltm-corrected / repair/state/invalid / 0 | Set the member explicitly down. |
| ltm-web / web/binding/missing-policy / 0 | 01020036 | ltm-corrected / repair/waf/attached / 0 | declare the ASM policy. |
| ltm-web / web/binding/no-http / 0 | 01070309 | ltm-corrected / repair/waf/attached / 0 | include HTTP. |
| ltm-web / web/binding/no-controls / 0 | 010716f2 | ltm-corrected / repair/waf/attached / 0 | include ASM controls. |
| ltm-web / web/binding/no-actions / 0 | 0107172b | ltm-corrected / repair/waf/attached / 0 | add the ASM enable action. |
| ltm-web / web/binding/missing-log / 0 | 01020036 | ltm-corrected / repair/waf/logging / 0 | select the existing illegal-request log profile. |
| ltm-web / web/factor/100000 / 0 | 01070734 | ltm-corrected / repair/factor/100000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/100010 / 0 | 01070734 | ltm-corrected / repair/factor/100010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/100100 / 0 | 01070734 | ltm-corrected / repair/factor/100100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/100110 / 0 | 01070734 | ltm-corrected / repair/factor/100110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/101000 / 0 | 01070309 | ltm-corrected / repair/factor/101000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/101010 / 0 | 01070309 | ltm-corrected / repair/factor/101010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/101100 / 0 | 01070309 | ltm-corrected / repair/factor/101100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/101110 / 0 | 01070309 | ltm-corrected / repair/factor/101110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/110000 / 0 | 01070734 | ltm-corrected / repair/factor/110000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/110010 / 0 | 01070734 | ltm-corrected / repair/factor/110010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/110100 / 0 | 01070734 | ltm-corrected / repair/factor/110100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/110110 / 0 | 01070734 | ltm-corrected / repair/factor/110110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/111000 / 0 | 01070309 | ltm-corrected / repair/factor/111000 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/111010 / 0 | 01070309 | ltm-corrected / repair/factor/111010 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/111100 / 0 | 01070309 | ltm-corrected / repair/factor/111100 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/factor/111110 / 0 | 01070309 | ltm-corrected / repair/factor/111110 / 0 | Add HTTP. Preserve the other switches. |
| ltm-web / web/missing-profile / 0 | 01020036 | ltm-corrected / repair/waf/attached / 0 | Use the existing websecurity profile instead of referencing a missing profile or creating another default. |
| ltm-web / web/custom-profile / 0 | 010716d7 | ltm-corrected / repair/waf/attached / 0 | Use the existing websecurity profile instead of referencing a missing profile or creating another default. |
| rc29-results / weighted/member/1-0 / 0 | 0107007a | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/member/0-1 / 0 | 0107007a | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/member/0-0 / 0 | 0107007a | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/member/2-4294967296 / 0 | INPUT_REJECTED | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/member/-1-1 / 0 | INPUT_REJECTED | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/member/other-level / 0 | 0107007a | rc29-results / weighted/member/1-1 / 0 | Set positive connection limits on both members. |
| rc29-results / weighted/node/1-0 / 0 | 0107007b | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / weighted/node/0-1 / 0 | 0107007b | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / weighted/node/0-0 / 0 | 0107007b | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / weighted/node/2-4294967296 / 0 | INPUT_REJECTED | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / weighted/node/-1-1 / 0 | INPUT_REJECTED | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / weighted/node/other-level / 0 | 0107007b | rc29-results / weighted/node/1-1 / 0 | Set positive connection limits on both nodes. |
| rc29-results / https/qa_missing/enabled / 0 | 01020036 | rc29-results / https/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / https/qa_missing/disabled / 0 | 01020036 | rc29-results / https/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / https/qa_missing/omitted / 0 | 01020036 | rc29-results / https/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / https/clientssl/invalid / 0 | SYNTAX_REJECTED | rc29-results / https/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / https/qa_missing/invalid / 0 | SYNTAX_REJECTED | rc29-results / https/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/clientssl/enabled / 0 | 01070734 | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/qa_missing/enabled / 0 | 01020036 | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/qa_missing/disabled / 0 | 01020036 | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/clientssl/omitted / 0 | 01070734 | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/qa_missing/omitted / 0 | 01020036 | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/clientssl/invalid / 0 | SYNTAX_REJECTED | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-results / http2/qa_missing/invalid / 0 | SYNTAX_REJECTED | rc29-results / http2/clientssl/disabled / 0 | Use the existing clientssl parent and disable renegotiation. |
| rc29-pools / pool/min-active-members/4294967296 / 0 | INPUT_REJECTED | rc29-pools / pool/min-active-members/1 / 0 | Use 1 for min-active-members. |
| rc29-pools / pool/min-active-members/-1 / 0 | INPUT_REJECTED | rc29-pools / pool/min-active-members/1 / 0 | Use 1 for min-active-members. |
| rc29-pools / pool/slow-ramp-time/4294967296 / 0 | INPUT_REJECTED | rc29-pools / pool/slow-ramp-time/1 / 0 | Use 1 for slow-ramp-time. |
| rc29-pools / pool/slow-ramp-time/-1 / 0 | INPUT_REJECTED | rc29-pools / pool/slow-ramp-time/1 / 0 | Use 1 for slow-ramp-time. |
| rc29-pools / pool/reselect-tries/65536 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/reselect-tries/2147483647 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/reselect-tries/2147483648 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/reselect-tries/4294967295 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/reselect-tries/4294967296 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/reselect-tries/-1 / 0 | INPUT_REJECTED | rc29-pools / pool/reselect-tries/1 / 0 | Use 1 for reselect-tries. |
| rc29-pools / pool/service-down-action/invalid / 0 | SYNTAX_REJECTED | rc29-pools / pool/service-down-action/none / 0 | Use none for service-down-action. |
| rc29-listeners / listener/connection-limit/4294967296 / 0 | INPUT_REJECTED | rc29-listeners / listener/connection-limit/1 / 0 | Use 1 for connection-limit. |
| rc29-listeners / listener/connection-limit/-1 / 0 | INPUT_REJECTED | rc29-listeners / listener/connection-limit/1 / 0 | Use 1 for connection-limit. |
| rc29-listeners / listener/rate-limit/4294967296 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit/1 / 0 | Use 1 for rate-limit. |
| rc29-listeners / listener/rate-limit/-1 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit/1 / 0 | Use 1 for rate-limit. |
| rc29-listeners / listener/rate-limit-mode/invalid / 0 | SYNTAX_REJECTED | rc29-listeners / listener/rate-limit-mode/object / 0 | Use object for rate-limit-mode. |
| rc29-listeners / listener/rate-limit-src-mask/4294967296 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit-src-mask/1 / 0 | Use 1 for rate-limit-src-mask. |
| rc29-listeners / listener/rate-limit-src-mask/-1 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit-src-mask/1 / 0 | Use 1 for rate-limit-src-mask. |
| rc29-listeners / listener/rate-limit-dst-mask/4294967296 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit-dst-mask/1 / 0 | Use 1 for rate-limit-dst-mask. |
| rc29-listeners / listener/rate-limit-dst-mask/-1 / 0 | INPUT_REJECTED | rc29-listeners / listener/rate-limit-dst-mask/1 / 0 | Use 1 for rate-limit-dst-mask. |
| rc29-network / missingVlan / 0 | 01070277 | rc29-network / self / 0 | Include the VLAN. |
| rc29-network / invalidMask / 0 | SYNTAX_REJECTED | rc29-network / self / 0 | Use the tested self IP prefix. |
| rc29-network / overlappingSelf / 0 | 0107176c | rc29-network / self / 0 | Remove the overlapping self IP. |
| rc29-network / missingListenerVlan / 0 | 01070335 | rc29-network / complete / 0 | Supply the listener VLAN. |
| rc29-network / missingPool / 0 | 01020036 | rc29-network / complete / 0 | Include the pool. |
| rc29-network / missingMonitor / 0 | 01070022 | rc29-network / complete / 0 | Use the existing monitor. |
| rc29-plain / plain/cookie/nohttp/tls/tcp / 0 | 01070309 | rc29-plain / plain/cookie/http/tls/tcp / 0 | Add the HTTP profile. |
| rc29-plain / plain/cookie/nohttp/tls/http / 0 | 01070309 | rc29-plain / plain/cookie/http/tls/http / 0 | Add the HTTP profile. |
| rc29-plain / plain/cookie/nohttp/tls/https / 0 | 01070309 | rc29-plain / plain/cookie/http/tls/https / 0 | Add the HTTP profile. |
| rc29-plain / plain/cookie/nohttp/notls/tcp / 0 | 01070309 | rc29-plain / plain/cookie/http/notls/tcp / 0 | Add the HTTP profile. |
| rc29-plain / plain/cookie/nohttp/notls/http / 0 | 01070309 | rc29-plain / plain/cookie/http/notls/http / 0 | Add the HTTP profile. |
| rc29-plain / plain/cookie/nohttp/notls/https / 0 | 01070309 | rc29-plain / plain/cookie/http/notls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/tls/tcp / 0 | 01070309 | rc29-bound / bound/cookie/http/tls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/tls/http / 0 | 01070309 | rc29-bound / bound/cookie/http/tls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/tls/https / 0 | 01070309 | rc29-bound / bound/cookie/http/tls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/notls/tcp / 0 | 01070309 | rc29-bound / bound/cookie/http/notls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/notls/http / 0 | 01070309 | rc29-bound / bound/cookie/http/notls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/cookie/nohttp/notls/https / 0 | 01070309 | rc29-bound / bound/cookie/http/notls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/tls/tcp / 0 | 01070734 | rc29-bound / bound/source_addr/http/tls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/tls/http / 0 | 01070734 | rc29-bound / bound/source_addr/http/tls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/tls/https / 0 | 01070734 | rc29-bound / bound/source_addr/http/tls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/notls/tcp / 0 | 01070734 | rc29-bound / bound/source_addr/http/notls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/notls/http / 0 | 01070734 | rc29-bound / bound/source_addr/http/notls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/source_addr/nohttp/notls/https / 0 | 01070734 | rc29-bound / bound/source_addr/http/notls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/tls/tcp / 0 | 01070734 | rc29-bound / bound/ssl/http/tls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/tls/http / 0 | 01070734 | rc29-bound / bound/ssl/http/tls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/tls/https / 0 | 01070734 | rc29-bound / bound/ssl/http/tls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/notls/tcp / 0 | 01070734 | rc29-bound / bound/ssl/http/notls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/notls/http / 0 | 01070734 | rc29-bound / bound/ssl/http/notls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/ssl/nohttp/notls/https / 0 | 01070734 | rc29-bound / bound/ssl/http/notls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/tls/tcp / 0 | 01070734 | rc29-bound / bound/none/http/tls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/tls/http / 0 | 01070734 | rc29-bound / bound/none/http/tls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/tls/https / 0 | 01070734 | rc29-bound / bound/none/http/tls/https / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/notls/tcp / 0 | 01070734 | rc29-bound / bound/none/http/notls/tcp / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/notls/http / 0 | 01070734 | rc29-bound / bound/none/http/notls/http / 0 | Add the HTTP profile. |
| rc29-bound / bound/none/nohttp/notls/https / 0 | 01070734 | rc29-bound / bound/none/http/notls/https / 0 | Add the HTTP profile. |
| rc29-access / apm/absent-policy/tls/cookie / 0 | 01020036 | rc29-access / apm/complete/tls/cookie / 0 | Include the policy. |
| rc29-access / apm/absent-policy/tls/no-cookie / 0 | 01020036 | rc29-access / apm/complete/tls/no-cookie / 0 | Include the policy. |
| rc29-access / apm/absent-policy/no-tls/cookie / 0 | 01020036 | rc29-access / apm/complete/no-tls/cookie / 0 | Include the policy. |
| rc29-access / apm/absent-policy/no-tls/no-cookie / 0 | 01020036 | rc29-access / apm/complete/no-tls/no-cookie / 0 | Include the policy. |
| rc29-access / apm/missing-log/tls/cookie / 0 | 01070734 | rc29-access / apm/complete/tls/cookie / 0 | Reference the default log setting. |
| rc29-access / apm/missing-log/tls/no-cookie / 0 | 01070734 | rc29-access / apm/complete/tls/no-cookie / 0 | Reference the default log setting. |
| rc29-access / apm/missing-log/no-tls/cookie / 0 | 01070734 | rc29-access / apm/complete/no-tls/cookie / 0 | Reference the default log setting. |
| rc29-access / apm/missing-log/no-tls/no-cookie / 0 | 01070734 | rc29-access / apm/complete/no-tls/no-cookie / 0 | Reference the default log setting. |
| rc29-access / apm/absent-log/tls/cookie / 0 | APM_LOG_WARNING | rc29-access / apm/complete/tls/cookie / 0 | Specify the default log setting explicitly. |
| rc29-access / apm/absent-log/tls/no-cookie / 0 | APM_LOG_WARNING | rc29-access / apm/complete/tls/no-cookie / 0 | Specify the default log setting explicitly. |
| rc29-access / apm/absent-log/no-tls/cookie / 0 | APM_LOG_WARNING | rc29-access / apm/complete/no-tls/cookie / 0 | Specify the default log setting explicitly. |
| rc29-access / apm/absent-log/no-tls/no-cookie / 0 | APM_LOG_WARNING | rc29-access / apm/complete/no-tls/no-cookie / 0 | Specify the default log setting explicitly. |
| rc29-access / apm/missing-profile/tls/cookie / 0 | 01020036 | rc29-access / apm/complete/tls/cookie / 0 | Reference the declared profile. |
| rc29-access / apm/missing-profile/tls/no-cookie / 0 | 01020036 | rc29-access / apm/complete/tls/no-cookie / 0 | Reference the declared profile. |
| rc29-access / apm/missing-profile/no-tls/cookie / 0 | 01020036 | rc29-access / apm/complete/no-tls/cookie / 0 | Reference the declared profile. |
| rc29-access / apm/missing-profile/no-tls/no-cookie / 0 | 01020036 | rc29-access / apm/complete/no-tls/no-cookie / 0 | Reference the declared profile. |
| rc29-access / apm/missing-http/tls/cookie / 0 | 01070309 | rc29-access / apm/complete/tls/cookie / 0 | Attach HTTP. |
| rc29-access / apm/missing-http/tls/no-cookie / 0 | 01070734 | rc29-access / apm/complete/tls/no-cookie / 0 | Attach HTTP. |
| rc29-access / apm/missing-http/no-tls/cookie / 0 | 01070309 | rc29-access / apm/complete/no-tls/cookie / 0 | Attach HTTP. |
| rc29-access / apm/missing-http/no-tls/no-cookie / 0 | 01070734 | rc29-access / apm/complete/no-tls/no-cookie / 0 | Attach HTTP. |
| rc29-apm-controls / apm / 0 | 01071175 | rc29-apm-controls / apm / 10 | Supply bind settings and disable pool use for this single server. |
| rc29-apm-controls / apm / 1 | 01020036 | rc29-apm-controls / apm / 8 | Include the referenced access policy. |
| rc29-apm-controls / apm / 2 | 01071c08 | rc29-apm-controls / apm / 9 | Associate the access policy with a profile. |
| rc29-apm-controls / apm / 3 | SYNTAX_REJECTED | rc29-apm-controls / apm / 6 | Set webtop-type full. |
| rc29-apm-controls / apm / 4 | 01071176 | rc29-apm-controls / apm / 10 | Supply the bind value locally and disable pool use. |
| rc29-apm-controls / apm / 5 | 01071341 | rc29-apm-controls / apm / 6 | Set webtop-type full. |
| rc29-apm-controls / apm / 7 | 01071381 | rc29-apm-controls / apm / 10 | Disable pool use for a single server. |
| rc29-dns / dns / 2 | 01070233 | rc29-dns / dns / 3 | Declare the referenced A pool. |
| rc29-dns / dns / 4 | SYNTAX_REJECTED | rc29-dns-transaction / gtm listener / 0 | Use a GTM listener transaction instead of a merge file. |
| rc29-dns-ltm / dns-ltm / 1 | 01020036 | rc29-dns-ltm / dns-ltm / 0 | Inherit from /Common/dns. |
| rc29-dns-ltm / dns-ltm / 2 | 01020036 | rc29-dns-ltm / dns-ltm / 3 | Create the referenced DNS profile. |
| rc29-dns-ltm / dns-ltm / 4 | 01020036 | rc29-dns-ltm / dns-ltm / 5 | Create the referenced DNS profile. |
| rc29-waf / waf / 0 | SYNTAX_REJECTED | rc29-waf / waf / 1 | Use inactive. |
| rc29-waf / waf / 4 | 010716d9 | rc29-waf / waf / 5 | Attach websecurity. |
| ve-verdicts / ltm / 1 | 01020056 | rc29-historical / ltm / 0 | Create and reference a pool. |
| ve-verdicts / net / 1 | 01071bf1 | ve-verdicts / net / 0 | Use a valid VLAN tag. |
| ve-verdicts / ssl / 1 | 01020036 | ve-verdicts / ssl / 0 | Use the existing clientssl parent. |
| ve-verdicts / irules / 1 | 01070341 | rc29-historical / irules / 0 | Define and attach the HTTP rule and profiles. |
| ve-verdicts / ltm-dns / 1 | 01020036 | ve-verdicts / ltm-dns / 0 | Use the existing DNS parent. |
| ve-verdicts / cm / 1 | 01020036 | ve-verdicts / cm / 0 | Omit the nonexistent device until trusted. |
| ve-verdicts / asm / 0 | SYNTAX_REJECTED | ve-verdicts / asm / 1 | Use inactive. |
| ve-verdicts / sys-file / 0 | 01070277 | ve-verdicts / sys-file / 1 | Reference an existing matching lab certificate and key. |
| ve-verdicts / analytics / 0 | 01071af9 | rc29-historical / analytics / 0 | Separate the bare address from offbox-tcp-port. |
| ve-verdicts / analytics / 1 | 01071af9 | rc29-historical / analytics / 0 | Separate the bare address from offbox-tcp-port. |
| ve-verdicts / analytics / 2 | SYNTAX_REJECTED | rc29-historical / analytics / 0 | Separate the bare address from offbox-tcp-port. |
| ve-verdicts / afm / 0 | SYNTAX_REJECTED | rc29-afm / afm / 0 | Create the list in a transaction and reference it with explicit rule placement. |
| ve-verdicts / afm / 1 | 01020036 | rc29-afm / afm / 0 | Create the list in a transaction and reference it with explicit rule placement. |
| ve-verdicts / afm / 4 | SYNTAX_REJECTED | rc29-afm / afm / 0 | Create the list in a transaction and reference it with explicit rule placement. |
| ve-verdicts / apm / 0 | 01071175 | rc29-apm-controls / apm / 10 | Supply bind settings and disable pool use for this single server. |
| ve-verdicts / apm / 1 | 01020036 | rc29-apm-controls / apm / 8 | Include the referenced access policy. |
| ve-verdicts / apm / 2 | 01071c08 | rc29-apm-controls / apm / 9 | Associate the access policy with a profile. |
| ve-verdicts / apm / 3 | SYNTAX_REJECTED | rc29-apm-controls / apm / 6 | Set webtop-type full. |
| ve-verdicts / apm / 4 | 01071176 | rc29-apm-controls / apm / 10 | Supply the bind value locally and disable pool use. |
| ve-verdicts / apm / 5 | 01071341 | rc29-apm-controls / apm / 6 | Set webtop-type full. |
| ve-verdicts / gtm / 2 | 01070233 | rc29-dns / dns / 3 | Declare the referenced A pool. |
| ve-verdicts / gtm / 4 | SYNTAX_REJECTED | rc29-dns-transaction / gtm listener / 0 | Use a GTM listener transaction instead of a merge file. |
| ve-verdicts / cgnat / 0 | SYNTAX_REJECTED | ve-verdicts / cgnat / 1 | Use a plain CIDR member. |
| ve-verdicts / ilx / 0 | SYNTAX_REJECTED | rc29-ilx-lifecycle / empty workspace / 0 | Omit the unsupported description. Empty workspace verified live only. File merge and dry run remain blocked. |
| ve-verdicts / ilx / 2 | SYNTAX_REJECTED | rc29-ilx-lifecycle / empty workspace / 0 | Empty workspace verified live only. File merge and dry run remain blocked. |
| ve-verdicts / lc / 0 | INPUT_REJECTED | ve-verdicts / lc / 2 | Provide a datacenter and router addresses. |
| ve-verdicts / lc / 1 | INPUT_REJECTED | ve-verdicts / lc / 2 | Provide a datacenter and router addresses. |
| ve-verdicts / urldb / 0 | SYNTAX_REJECTED | rc29-historical / urldb / 0 | Disable the named download schedule. |
| ve-verdicts / urldb / 2 | 01070734 | ve-verdicts / urldb / 1 | Add the category display name. |
| ve-enabled / afm / 0 | SYNTAX_REJECTED | rc29-afm / afm / 0 | Create the list in a transaction and reference it with explicit rule placement. |
| ve-enabled / afm / 1 | 01020036 | rc29-afm / afm / 0 | Create the list in a transaction and reference it with explicit rule placement. |
| ve-enabled / apm / 0 | 01071175 | rc29-apm-controls / apm / 10 | Supply bind settings and disable pool use for this single server. |
| ve-enabled / apm / 1 | 01020036 | rc29-apm-controls / apm / 8 | Include the referenced access policy. |
| ve-enabled / apm / 2 | 01071c08 | rc29-apm-controls / apm / 9 | Associate the access policy with a profile. |
| ve-enabled / apm / 3 | SYNTAX_REJECTED | rc29-apm-controls / apm / 6 | Set webtop-type full. |
| ve-enabled / apm / 4 | 01071176 | rc29-apm-controls / apm / 10 | Supply the bind value locally and disable pool use. |
| ve-enabled / gtm / 2 | 01070233 | rc29-dns / dns / 3 | Declare the referenced A pool. |
| ve-enabled / gtm / 4 | SYNTAX_REJECTED | rc29-dns-transaction / gtm listener / 0 | Use a GTM listener transaction instead of a merge file. |
| ve-enabled / cgnat / 0 | SYNTAX_REJECTED | ve-verdicts / cgnat / 1 | Use a plain CIDR member. |
| ve-enabled / lc / 0 | INPUT_REJECTED | ve-verdicts / lc / 2 | Provide a datacenter and router addresses. |
| ve-enabled / lc / 1 | INPUT_REJECTED | ve-verdicts / lc / 2 | Provide a datacenter and router addresses. |
| ve-enabled / urldb / 0 | SYNTAX_REJECTED | rc29-historical / urldb / 0 | Disable the named download schedule. |
| ve-enabled / urldb / 2 | 01070734 | ve-verdicts / urldb / 1 | Add the category display name. |
| ve-enabled / ilx / 0 | SYNTAX_REJECTED | rc29-ilx-lifecycle / empty workspace / 0 | Omit the unsupported description. Empty workspace verified live only. File merge and dry run remain blocked. |
| ve-enabled / ilx / 1 | INCONCLUSIVE | BLOCKED | Plugin exception quarantined. No replay. |
| ve-enabled / ilx / 2 | SYNTAX_REJECTED | rc29-ilx-lifecycle / empty workspace / 0 | Empty workspace verified live only. File merge and dry run remain blocked. |
