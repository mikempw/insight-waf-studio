# RC.91 historical VE merge coverage

This offline report covers the frozen TMOS 17.5.1.6 build 0.0.25 merge trials. It does not contact a device. It excludes hardware, TMSH transaction trials, committed changes and rollback. The tables describe overlapping groups. Do not add their totals.

## Paired appliance results

Each of the two VEs received the same 1581 distinct declarations, including 2 credential templates. ASM + LTM and APM + LTM agreed on the outcome class of every declaration. Counts below are per VE. The comparison preserves separate syntax, input and MCPD rejections. A warning is a separate outcome.

The frozen forecast matched 3162 of 3162 outcomes with 0 classifier disagreements and 0 unknowns. The forecast distinguishes possible acceptance, rejection risk and warning risk. It groups syntax, input and MCPD rejections under rejection risk. The strict verifier still required review for 1164 profile outcomes. This is a comparison with recorded results, without a new engine run or a claim of accuracy on unseen configurations.

### Explicit object families

Only 19 of 37 object-family sets include both an acceptance and an MCPD rejection. The remaining sets need more controls. Each declaration contributes to one set, based on its explicit top-level objects. A nested reference to a profile or rule never adds a second object family. DNS groups GTM objects including links. SSL groups client and server SSL profiles. SSLO provisioning represents a provisioning setting only.

Profile flags show which paired inventories listed the relevant module names. ASM and APM refer to their respective LTM profiles. Neither means at least one relevant provisioning flag is absent in each inventory. This affects 15 sets covering 273 declarations. The label n/a indicates no separate flag was assessed. The flags describe inventory only. Neither module operation nor licensing follows from parser acceptance.

| Object families | Inputs | Accepted | MCPD reject | Syntax reject | Input reject | Warning | Unknown | Profile flags |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| AFM | 35 | 23 | 8 | 4 | 0 | 0 | 0 | Neither |
| AFM + ASM + DNS + LTM + SSL | 18 | 18 | 0 | 0 | 0 | 0 | 0 | Neither |
| AFM + LTM | 53 | 43 | 10 | 0 | 0 | 0 | 0 | Neither |
| APM | 23 | 8 | 12 | 3 | 0 | 0 | 0 | APM |
| APM + LTM | 37 | 7 | 26 | 0 | 0 | 4 | 0 | APM |
| APM + LTM + SSL + iRules | 8 | 8 | 0 | 0 | 0 | 0 | 0 | APM |
| APM + LTM + iRules | 8 | 8 | 0 | 0 | 0 | 0 | 0 | APM |
| ASM | 14 | 13 | 0 | 1 | 0 | 0 | 0 | ASM |
| ASM + DNS + LTM + Network | 2 | 2 | 0 | 0 | 0 | 0 | 0 | Neither |
| ASM + LTM | 182 | 80 | 99 | 3 | 0 | 0 | 0 | ASM |
| ASM + LTM + Network | 2 | 1 | 1 | 0 | 0 | 0 | 0 | ASM |
| ASM + LTM + SSL | 59 | 45 | 14 | 0 | 0 | 0 | 0 | ASM |
| ASM + LTM + iRules | 31 | 11 | 13 | 7 | 0 | 0 | 0 | ASM |
| AVR | 2 | 2 | 0 | 0 | 0 | 0 | 0 | Neither |
| Admin partition | 1 | 1 | 0 | 0 | 0 | 0 | 0 | n/a |
| Analytics | 4 | 1 | 2 | 1 | 0 | 0 | 0 | n/a |
| Application service | 1 | 1 | 0 | 0 | 0 | 0 | 0 | n/a |
| CGNAT | 5 | 2 | 0 | 3 | 0 | 0 | 0 | Neither |
| DNS | 77 | 56 | 12 | 3 | 6 | 0 | 0 | Neither |
| DNS + LTM | 66 | 50 | 16 | 0 | 0 | 0 | 0 | Neither |
| DoS | 3 | 3 | 0 | 0 | 0 | 0 | 0 | Neither |
| FPS | 2 | 2 | 0 | 0 | 0 | 0 | 0 | Neither |
| HA group | 2 | 1 | 1 | 0 | 0 | 0 | 0 | n/a |
| LTM | 804 | 630 | 113 | 25 | 32 | 4 | 0 | Both |
| LTM + Network | 10 | 7 | 3 | 0 | 0 | 0 | 0 | Both |
| LTM + SSL | 82 | 62 | 12 | 8 | 0 | 0 | 0 | Both |
| LTM + iRules | 17 | 14 | 2 | 1 | 0 | 0 | 0 | Both |
| Network | 16 | 4 | 9 | 3 | 0 | 0 | 0 | n/a |
| PEM | 2 | 2 | 0 | 0 | 0 | 0 | 0 | Neither |
| SSL | 4 | 2 | 2 | 0 | 0 | 0 | 0 | n/a |
| SSLO provisioning | 1 | 1 | 0 | 0 | 0 | 0 | 0 | Neither |
| SWG | 1 | 1 | 0 | 0 | 0 | 0 | 0 | Neither |
| Security log | 1 | 1 | 0 | 0 | 0 | 0 | 0 | n/a |
| System NTP | 1 | 1 | 0 | 0 | 0 | 0 | 0 | n/a |
| URL database | 4 | 2 | 1 | 1 | 0 | 0 | 0 | Neither |
| iRules | 1 | 1 | 0 | 0 | 0 | 0 | 0 | n/a |
| iRules LX | 2 | 0 | 0 | 2 | 0 | 0 | 0 | Neither |
| **Total** | 1581 | 1114 | 356 | 65 | 38 | 8 | 0 |  |

### Earlier evidence for flags missing from the pair

For the 273 inputs marked Neither, this table checks the earlier archive for an exact declaration hash on a profile listing every tracked flag for the family. Each declaration counts once. Unknown covers absent, inconclusive or conflicting observations. A renamed declaration cannot inherit its source result. A GTM link recorded with LC alone does not establish the GTM flag.

| Object families | Inputs | Accepted | MCPD reject | Syntax reject | Input reject | Warning | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AFM | 35 | 20 | 4 | 1 | 0 | 0 | 10 |
| AFM + ASM + DNS + LTM + SSL | 18 | 16 | 0 | 0 | 0 | 0 | 2 |
| AFM + LTM | 53 | 40 | 8 | 0 | 0 | 0 | 5 |
| ASM + DNS + LTM + Network | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| AVR | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| CGNAT | 5 | 2 | 0 | 1 | 0 | 0 | 2 |
| DNS | 77 | 53 | 8 | 1 | 0 | 0 | 15 |
| DNS + LTM | 66 | 49 | 10 | 0 | 0 | 0 | 7 |
| DoS | 3 | 1 | 0 | 0 | 0 | 0 | 2 |
| FPS | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| PEM | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| SSLO provisioning | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| SWG | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| URL database | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| iRules LX | 2 | 0 | 0 | 2 | 0 | 0 | 0 |
| **Total** | 273 | 193 | 31 | 6 | 0 | 0 | 43 |

### Source partitions

These are the same declarations grouped by [trial partition](test/rc88-full-trial.mjs). Parts 0 through 6 cover the primary corpus. The remaining two parts use renamed inputs. Duplicate declaration hashes fail the audit. Repeated observations of the same inputs are excluded.

| Partition | Inputs | Accepted | MCPD reject | Syntax reject | Input reject | Warning | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 194 | 194 | 0 | 0 | 0 | 0 | 0 |
| 1 | 194 | 156 | 38 | 0 | 0 | 0 | 0 |
| 2 | 194 | 149 | 33 | 10 | 0 | 2 | 0 |
| 3 | 194 | 97 | 87 | 8 | 2 | 0 | 0 |
| 4 | 194 | 138 | 27 | 7 | 22 | 0 | 0 |
| 5 | 194 | 111 | 61 | 16 | 2 | 4 | 0 |
| 6 | 189 | 189 | 0 | 0 | 0 | 0 | 0 |
| variants | 100 | 26 | 55 | 12 | 6 | 1 | 0 |
| followup | 128 | 54 | 55 | 12 | 6 | 1 | 0 |
| **Total** | 1581 | 1114 | 356 | 65 | 38 | 8 | 0 |

## Earlier provisioning profiles

The [historical index](public/rc88-mcpd-index.mjs) contains 1354 distinct proposal hashes across 18 provisioning profiles. Each profile and proposal pair is counted once. The profiles refer to provisioned modules, irrespective of the objects in a declaration. For example, a profile with AFM enabled may have validated a declaration containing only LTM objects. Unknown includes the inconclusive iRules LX record. Neither paired iRules LX syntax rejection supplies a successful control on that original profile.

| Provisioned profile | Inputs | Accepted | MCPD reject | Syntax reject | Input reject | Warning | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| afm,asm,gtm,ltm | 85 | 74 | 11 | 0 | 0 | 0 | 0 |
| afm,asm,ltm | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| apm,asm,ltm | 9 | 4 | 4 | 1 | 0 | 0 | 0 |
| apm,dos,fps,lc,ltm | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| apm,ltm | 51 | 24 | 22 | 1 | 0 | 4 | 0 |
| asm,avr,cgnat,ltm,pem,sslo | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| asm,avr,ltm | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,cgnat,ltm | 2 | 1 | 0 | 1 | 0 | 0 | 0 |
| asm,dos,ltm | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,fps,ltm | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,gtm,ltm | 209 | 169 | 38 | 2 | 0 | 0 | 0 |
| asm,ilx,ltm | 3 | 0 | 0 | 2 | 0 | 0 | 1 |
| asm,lc,ltm | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| asm,ltm | 1027 | 776 | 182 | 41 | 26 | 2 | 0 |
| asm,ltm,pem | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,ltm,sslo | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,ltm,swg | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| asm,ltm,urldb | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| **Total** | 1410 | 1066 | 259 | 50 | 28 | 6 | 1 |

## Reproduce

From the repository root on Node 24, run `node scripts/rc91-module-coverage.mjs` to print this report and `node --test test/rc91-module-coverage.test.mjs` to check it. The audit rebuilds the historical index, verifies the [frozen forecasts](test/rc88-native-forecast.json) and all nine native-live receipts against pinned digests, binds each to its exact inputs and checks both profile orders. A mismatch in paired outcome classes requires separate profile tables.

For the next paired run, partition 5 covers the broadest range of families with both positive and negative inputs. Retest the missing control types on profiles that actually provision each relevant module. Keep untested profiles and absent combinations unknown.
