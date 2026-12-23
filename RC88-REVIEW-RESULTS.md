# RC.88 paired offline review results

Recorded 2026-12-23T22:03:59.256Z on TMOS 17.5.1.6 build 0.0.25.

Each VE evaluated the same 100 declarations in validation-only mode. The 73 review rows below represent 67 distinct inputs. The rest of the suite consists of alternatives and positive or negative controls.

Each result shows the appliance response followed by the strict offline status on the indicated synthetic profile. **Bold** marks a matching module profile. A different profile cannot demonstrate behavior under the original provisioning. The three LDAP rows share a template and used temporary values.

A strict pass covers modeled rollback only. A review keeps the original change blocked. Service alternatives intentionally change behavior. Controls on another profile cannot approve the original.

## Service changes (47)

| Source | Original profile | ASM + LTM | APM + LTM | Offline action |
| --- | --- | --- | --- | --- |
| ltm-verdicts #46 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare interval 0 timeout 16 → interval 5 timeout 16. |
| ltm-verdicts #47 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare interval 5 timeout 0 → interval 5 timeout 16. |
| ltm-verdicts #104 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 3 → min-active-members 2. |
| ltm-web #3 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare { inactive → { active. |
| ltm-web #42 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare { asm disable } → { asm enable policy /Common/qa_waf }. |
| rc29-listeners #30 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 33 → rate-limit-src-mask 32. |
| rc29-listeners #31 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 64 → rate-limit-src-mask 32. |
| rc29-listeners #32 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 128 → rate-limit-src-mask 32. |
| rc29-listeners #33 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 129 → rate-limit-src-mask 32. |
| rc29-listeners #34 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 255 → rate-limit-src-mask 32. |
| rc29-listeners #35 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 256 → rate-limit-src-mask 32. |
| rc29-listeners #36 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 65535 → rate-limit-src-mask 32. |
| rc29-listeners #37 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 65536 → rate-limit-src-mask 32. |
| rc29-listeners #38 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-src-mask 4294967295 → rate-limit-src-mask 32. |
| rc29-listeners #45 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 33 → rate-limit-dst-mask 32. |
| rc29-listeners #46 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 64 → rate-limit-dst-mask 32. |
| rc29-listeners #47 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 128 → rate-limit-dst-mask 32. |
| rc29-listeners #48 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 129 → rate-limit-dst-mask 32. |
| rc29-listeners #49 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 255 → rate-limit-dst-mask 32. |
| rc29-listeners #50 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 256 → rate-limit-dst-mask 32. |
| rc29-listeners #51 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 65535 → rate-limit-dst-mask 32. |
| rc29-listeners #52 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 65536 → rate-limit-dst-mask 32. |
| rc29-listeners #53 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare rate-limit-dst-mask 4294967295 → rate-limit-dst-mask 32. |
| rc29-pools #3 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 3 → min-active-members 2. |
| rc29-pools #4 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 255 → min-active-members 2. |
| rc29-pools #5 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 256 → min-active-members 2. |
| rc29-pools #6 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 65535 → min-active-members 2. |
| rc29-pools #7 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 65536 → min-active-members 2. |
| rc29-pools #8 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 2147483647 → min-active-members 2. |
| rc29-pools #9 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 2147483648 → min-active-members 2. |
| rc29-pools #10 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Compare min-active-members 4294967295 → min-active-members 2. |
| rc30-asm-services #31 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #32 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #33 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #34 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #36 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #37 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #38 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #39 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #41 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #42 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #43 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #44 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #46 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #47 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #48 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |
| rc30-asm-services #49 | asm,gtm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Compare { inactive → { active. |

## Module dependencies (16)

| Source | Original profile | ASM + LTM | APM + LTM | Offline action |
| --- | --- | --- | --- | --- |
| ltm-corrected #15 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / PASS | Check the apm profile access control on a separately provisioned model. |
| rc29-provisioned #7 | asm,ltm,swg | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Check the apm url-filter control on a separately provisioned model. |
| rc41-primary #0 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / PASS | Check the apm profile access control on a separately provisioned model. |
| rc41-primary #1 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / PASS | Check the apm profile access control on a separately provisioned model. |
| ve-verdicts #27 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the security firewall policy control on a separately provisioned model. |
| ve-verdicts #28 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the security firewall rule-list control on a separately provisioned model. |
| ve-verdicts #36 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / PASS | Check the apm resource webtop control on a separately provisioned model. |
| ve-verdicts #37 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the gtm datacenter control on a separately provisioned model. |
| ve-verdicts #38 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the gtm pool a control on a separately provisioned model. |
| ve-verdicts #40 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the gtm wideip a control on a separately provisioned model. |
| ve-verdicts #42 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the ltm profile analytics control on a separately provisioned model. |
| ve-verdicts #44 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the ltm lsn-pool control on a separately provisioned model. |
| ve-verdicts #47 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the pem policy control on a separately provisioned model. |
| ve-verdicts #48 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the security anti-fraud profile control on a separately provisioned model. |
| ve-verdicts #52 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the gtm link control on a separately provisioned model. |
| ve-verdicts #56 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Check the apm url-filter control on a separately provisioned model. |

## Current settings (7)

| Source | Original profile | ASM + LTM | APM + LTM | Offline action |
| --- | --- | --- | --- | --- |
| rc29-historical #2 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Verify explicit prior values and replay the generated inverse. |
| rc29-historical #3 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Verify explicit prior values and replay the generated inverse. |
| rc29-provisioned #3 | asm,avr,cgnat,ltm,pem,sslo | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Omit only when nominal provisioning is already confirmed. |
| rc29-provisioned #9 | asm,ltm,urldb | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Verify explicit prior values and replay the generated inverse. |
| ve-enabled #25 | asm,ltm,sslo | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Omit only when nominal provisioning is already confirmed. |
| ve-verdicts #10 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Verify explicit prior values and replay the generated inverse. |
| ve-verdicts #57 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Block first use. The lab observed residual configuration. |

## Directory credentials (3)

| Source | Original profile | ASM + LTM | APM + LTM | Offline action |
| --- | --- | --- | --- | --- |
| rc29-apm-controls #10 | apm,ltm | ACCEPTED / REVIEW | **ACCEPTED / REVIEW** | Keep on hold until the original binding and credential recovery can be verified. |
| rc41-mixed #3 | apm,asm,ltm | ACCEPTED / REVIEW | ACCEPTED / REVIEW | Keep on hold until the original binding and credential recovery can be verified. |
| rc41-primary #2 | asm,ltm | **ACCEPTED / REVIEW** | ACCEPTED / REVIEW | Keep on hold until the original binding and credential recovery can be verified. |
