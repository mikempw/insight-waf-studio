import {transportScopes} from './rc91-faststack-scopes.mjs';
import {coverageParts} from './rc91-triple-coverage.mjs';
import {studioEnrolled,withStudioReservation} from '../lib/rc91-studio-policy.mjs';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {labJournal as controllerJournal} from './rc57-authority.mjs';
// Opt-in, operator-attended transport test. No proposal, configuration or key input over MCP.
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {readinessReport} from './ve-readiness.mjs';
import {moduleReport} from './module-report.mjs';
import {transactions} from './rc29-historical.mjs';
import {runLabOperation} from './rc59-controller.mjs';
import {qualify} from './ve-qualification.mjs';
const [account,host,pins,confirm]=process.argv.slice(2);
const observe='Observe fixed synthetic verify-merge outcomes on a standalone baseline.';
const scopes=[
 ['filter-rc91','filter_rc91','Inspect URL filter availability and validate and discard existing filter projections.','filter91'],
 ['dnsanswer-rc91','dnsanswer_rc91','Inspect fixed DNS families and discard archived DNS components and paired removals.','dnsanswer91'],
 ['shared-rc91','shared_rc91','Inspect fixed object families and validate and discard existing detached objects and their inverses.','shared91'],
 ['namespace-rc91','namespace_rc91','Read fixed AFM namespace availability and discard ACL controls.','namespace91'],
 ['restore-rc91','restore_rc91','Validate and discard fixed staged LTM inverse controls under paired inventory guards.','restore91'],
 ['monitorwarn-rc91','monitorwarn_rc91','Validate and discard fixed monitor warning services and cleanup on both VEs.','monitorwarn91'],
 ['monitorfix-rc91','monitorfix_rc91','Validate and discard the paired corrected monitor services and cleanup on both VEs.','monitorfix91'],
 ['quorum-rc91','quorum_rc91','Validate and discard fixed LTM pool monitor edits on both VEs.','quorum91'],
 ...transportScopes.map(key=>[key+'-rc91',key+'_rc91','Validate and discard fixed '+key.slice(2)+' transport batches on both VEs.',key+'91']),
 ['gateway-rc91','gateway_rc91','Validate and discard fixed HTTP protocol and transport sequences on both VEs.','gateway91'],
 ['tlsorder-rc91','tlsorder_rc91','Validate and discard fixed TLS profile inheritance and removal sequences on both VEs.','tlsorder91'],
 ['transition-rc91','transition_rc91','Validate and discard fixed LTM queue and last-hop transitions on both VEs.','transition91'],
 ['dnatwords-rc91','dnatwords_rc91','Validate and discard fixed LTM translation syntax controls on both VEs.','dnatwords91'],
 ['availability-rc91','availability_rc91','Validate and discard fixed LTM node and member availability settings on both VEs.','availability91'],
 ['priorityedit-rc91','priorityedit_rc91','Validate and discard fixed LTM priority service edits on both VEs.','priorityedit91'],
 ['dnat-rc91','dnat_rc91','Validate and discard fixed LTM address and port translation edits on both VEs.','dnat91'],
 ['backlog-rc91','backlog_rc91','Validate and discard fixed LTM pool queue and recovery edits on both VEs.','backlog91'],
 ['threshold-rc91','threshold_rc91','Validate and discard fixed LTM pool monitor edits on both VEs.','threshold91'],
 ['dual-rc91','dual_rc91','Validate and discard fixed IPv4 and IPv6 priority pools on both VEs.','dual91'],
 ['affinity-rc91','affinity_rc91','Validate and discard fixed source persistence and FastHTTP trials on both VEs.','affinity91'],
 ['auto-rc91','auto_rc91','Validate and discard fixed automatic VLAN tag comparisons on both VEs.','auto91'],
 ['http-rc91','http_rc91','Validate and discard fixed HTTP service controls under paired inventory guards.','http91'],
 ['edit-rc91','edit_rc91','Validate and discard fixed edits to staged LTM objects under paired inventory guards.','edit91'],
 ['acl-rc91','acl_rc91','Validate and discard fixed AFM transactions under paired inventory guards.','acl91'],
 ['order-rc91','order_rc91','Validate and discard fixed linked LTM recovery batches under paired inventory guards.','order91'],
 ['protocol-rc91','protocol_rc91','Validate and discard fixed listener profile checks on both original VEs.','protocol91'],
 ['transient-rc91','transient_rc91','Validate and discard fixed transient dependency controls on both original VEs.','transient91'],
 ['ltm-rc91','ltm_rc91','Validate and discard 29 fixed LTM changes and their combined cleanup on both original VEs.','ltm91'],
 ...['pairs','controls','stacks','routes','waf','guards','firewall','fwattached','fwother','persistence','derived','snat','translations','novel','holdout','repairs','sites','queries','access','accessfix','accessprobe','affinity','dual','edge','private','bindings','health','probes','cadence','limits','sni','tlsstack','tlsfix','hostnames','tlsparent','tlssequence','h2','h2mode','h2router','h2extra','dnswafcustom','iroutes','iroutecustom','gateways','gatewaycustom','vsix','vsixcustom','adminflags','statuswords','httpproxy','httpmore','httpchains','httpoptions','cookiemore','cookielimits','cookieprofile','sourcemore','sourcemask','failmore','failover','methodmore','methodguard','methods','firefix','fireports','dnswaf','fastpath','fpcontrol','ceilings','aclmerge','filter','weights','tiers','selection','explicit','listeners','contexts','links','constraints','transport','remedies','state','triples',...coverageParts].map(part=>['full-rc88-'+part,'full_rc88_'+part,
    'RC.91 fixed mixed-module '+part+' on both VEs using verify-merge only.','full88',part]),
 ['full-rc88-followup','full_rc88_followup','Validate a second fixed prefix and 28 additional reference controls on both VEs.','full88','followup'],
 ['full-rc88-variants','full_rc88_variants','Validate 100 fixed renamed declarations on both VE profiles without applying them.','full88','variants'],
 ...Array.from({length:3},(_,n)=>['tmsh-rc88-'+n,'tmsh_rc88_'+n,'Validate and discard fixed transaction group '+(n+1)+' on both profiles.','tmsh88',n]),
 ...Array.from({length:7},(_,n)=>['full-rc88-'+n,'full_rc88_'+n,'Validate fixed VE catalog partition '+(n+1)+' of 7 on both profiles.','full88',n]),
 ['review-rc65','review_rc65','Inspect the original pair and verify authority availability. Never authorizes a write.','review65'],
 ['disposition-rc65','disposition_rc65','Inspect the reserved pair and record an independently signed historical disposition only. No unlock.','disposition65'],
 ['review-rc64','review_rc64','Read-only same-pair qualification review. Grants no device authority.','review64'],
 ['updates-rc74','updates_rc74','Read paired inventory and redacted software update log signals.','updates74'],
 ['archive-rc88','archive_rc88','Administrator-attended encrypted export of the two reserved VM disks. No guest edits.','archive88'],
 ['preserve-rc88','preserve_rc88','Encrypt two existing saved files per pinned VE locally. No change or reentry.','preserve88'],
 ['postcapture-rc91','postcapture_rc91','Capture a separate encrypted reference for the restored 114 GiB lab. Preserve the original.','postcapture91'],
 ['postcompare-rc91','postcompare_rc91','Compare the full paired inventory against both immutable references.','postcompare91'],
 ['postssl-rc91','postssl_rc91','Validate and discard the fixed SSL binding against the post-maintenance pair.','postssl91'],
 ['postfixes-rc91','postfixes_rc91','Repeat verify-merge for the 26 existing warning corrections on both maintenance profiles.','postfixes91'],
 ['postheld-rc91','postheld_rc91','Repeat verify-merge for the frozen review files on both maintenance profiles.','postheld91'],
 ['postprovision-rc91','postprovision_rc91','Validate and discard all fixed module combinations against the post-maintenance pair.','postprovision91'],
 ['growcopy-rc94','growcopy_rc94','Schedule the approved 32 GiB /appdata allocation on the guarded second VE copy.','growcopy94'],
 ['groworiginal-rc94','groworiginal_rc94','Schedule the approved allocation on the second original VE after a successful copy trial.','groworiginal94'],
 ['checkcopy-rc94','checkcopy_rc94','Measure the restarted copy and validate the fixed resource requests.','checkcopy94'],
 ['recovery1-rc94','recovery1_rc94','Rehearse one committed priority change and its inverse on isolated F5BIGIP1.','recover94',0],
 ['recovery2-rc94','recovery2_rc94','Rehearse one committed priority change and its inverse on isolated F5BIGIP2.','recover94',1],
 ['servicecheck-rc94','servicecheck_rc94','Validate and discard the fixed service and inverse on both enrolled VEs.','servicecheck94'],
 ['checkoriginal-rc94','checkoriginal_rc94','Measure the restarted original and validate the fixed resource requests.','checkoriginal94'],
 ['appdata-rc93','appdata_rc93','Inspect the paired /appdata filesystems and repeat the fixed validation-only resource checks.','appdata93'],
 ['return114-rc92','return114_rc92','Validate and discard the saved and running SSL bindings on the returned 114 GiB disk.','return11492'],
 ['trial124-rc92','trial124_rc92','Validate and discard fixed resource checks on a temporary 124 GiB copy and its peer.','trial12492'],
 ['postcapacity-rc91','postcapacity_rc91','Validate and discard the original six resource checks against the post-maintenance pair.','postcapacity91'],
 ['diskread-rc91','diskread_rc91','Inspect storage and list the frozen review families on the original VE pair. No transaction or checkpoint capture.','diskread91'],
 ['capacitycheck-rc91','capacitycheck_rc91','Validate and discard resource settings for the six existing RC.91 capacity reviews on the original VE pair.','capacitycheck91'],
 ['provisioncheck-rc91','provisioncheck_rc91','Validate and discard the fixed module level combinations from the RC.91 reviews on the original VE pair.','provisioncheck91'],
 ['reviewlist-rc91','reviewlist_rc91','Read only the declaration families and prior settings already present in the RC.91 reviews on both enrolled VEs.','reviewlist91'],
 ['diskcheck-rc91','diskcheck_rc91','Check both enrolled encrypted disk images, then repeat checkpoint-bound validation and discard.','diskcheck91'],
 ['requalify-rc91','requalify_rc91','Locally qualify both enrolled VEs for the fixed discard-only settings checks under the Studio operator reservation.','requalify91'],
 ['capture-rc91','capture_rc91','Record an encrypted comparison baseline without replacing an existing record or changing either VE.','capture91'],
 ['compare-rc91','compare_rc91','Compare both enrolled VEs with the protected local baseline. Never authorizes writes.','compare91'],
 ['recovery-rc91','recovery_rc91','Check the original saved pair against pinned encrypted copies and inspect module visibility without loading configuration.','recovery91'],
 ['baseline-rc88','baseline_rc88','Observe the pinned original pair twice for prospective drift comparison only.','baseline88'],
 ['cross-rc88','cross_rc88','Validate the same 100 fixed declarations on each VE without applying changes.','cross88'],
 ['predictions-rc88','predictions_rc88','Compare fixed offline forecasts with both VEs using validation only.','predictions88'],
 ['reviews-rc88','reviews_rc88','Recheck fixed VE declarations on the original pair without applying them.','reviews88'],
 ['access-rc88','access_rc88','Validate and discard fixed noncredential APM cases on the original secondary VE.','access88'],
 ['prior-rc91','prior_rc91','Compare effective settings and listed stanzas, then validate and discard fixed batches on both VEs.','settings88','prior'],
 ['settings-rc88','settings_rc88','Check readback on both original VEs. Validate and discard fixed platform batches.','settings88'],
 ['pair-rc88','pair_rc88','Validate and discard fixed pool change and recovery batches on the original two VEs. No commit or reentry.','pair88'],
 ['drift-rc73','drift_rc73','Compare both archived running digests and diagnose software update status drift.','drift73'],
 // Reuse the fixed verify-merge inspection path and its journal lock.
 ['merge-rc87-asm','merge_rc87_asm',observe,'merge82','rc87-asm'],
 ['merge-rc87-apm','merge_rc87_apm',observe,'merge82','rc87-apm'],
 ['merge-rc86-asm','merge_rc86_asm',observe,'merge82','rc86-asm'],
 ['merge-rc82-asm','merge_rc82_asm',observe,'merge82','rc82-asm'],
 ['merge-rc82-apm','merge_rc82_apm',observe,'merge82','rc82-apm'],
 ['additions-rc82','additions_rc82','Validate and discard fixed MTU, certificate and TLS fixtures.','additions82'],
 ['network-rc82','network_rc82','Validate and discard fixed route domain and static route fixtures.','network82'],
 ['profiles-rc81','profiles_rc81','Validate and discard fixed TLS and VLAN fixtures.','profiles81'],
 ['editor-rc80','editor_rc80','Validate and discard fixed offline editor batches. No user commands.','editor80'],
 ['checkpoint-rc72','checkpoint_rc72','Validate and discard restored controller checkpoints and remaining teardown.','checkpoint72'],
 ['resume-rc72','resume_rc72','Validate and discard residual services and their remaining cleanup steps.','resume72'],
 ['inverse-rc70','inverse_rc70','Validate and discard pre-edited services and independent inverse commands.','inverse70'],
 ['services-rc63','services_rc63','Validate and discard IPv4 and IPv6 HTTP and TLS priority service batches.','services63'],
 ['baseline-rc61','baseline_rc61','Compare both reserved VEs with the historical configuration and journal.','baseline61'],
 ['prefix-rc60','prefix_rc60','Validate and discard fixed network, HTTP and TLS prefixes with their inverses.','prefix60'],
 ['lock-rc59','lock_rc59','Measure cooperative lock contention on the reserved pair. No configuration changes.','contention59'],
 ['review-rc58','review_rc58','Read-only comparison of two retired lab fixtures and archived incidents.','review58'],
 ['current-rc54','current_rc54','Validate and discard fixed LTM, analytics and SSLO batches on 17.5.1.6 build 0.0.25.','current54'],
 ['platform-rc52','platform_rc52','Fixed first-use exercise on an isolated snapshot-backed standalone VE.','platform52'],
 ['copy-ha-rc94','copy_ha_rc94','Run the fixed paired LTM exercise on both enrolled disposable disks.','ha94'],
 ['waf-copy-rc94','waf_copy_rc94','Request ASM provisioning or restore a fixed WAF fixture on the enrolled second VE disposable disk.','wafcopy94'],
 ['waf-rc94','waf_rc94','Exercise and restore a fixed WAF and LTM association on the enrolled empty ASM lab.','waf94'],
 ['workflow-rc94','workflow_rc94','Exercise and restore a fixed standalone priority change using both MCP journals.','workflow94'],
 ['pair-rc51','pair_rc51','One fixed HA exercise on two exclusively reserved snapshot-backed VEs.','pair51'],
 ['journal-rc50','journal_rc50','Exercise the journaled fixed pool priority workflow on a snapshot-backed standalone VE.','journal50'],
 ['service-rc49','service_rc49','Rehearse a fixed HTTP service on a snapshot-backed isolated lab.','service49',false],
 ['fault-rc49','fault_rc49','Require a controlled HTTP 503 and restored service on an isolated lab.','service49',true],
 ['pool-rc48','pool_rc48','Rehearse a fixed metadata edit on a snapshot-backed isolated lab pool.','pool48'],
 ['platform-rc47','platform_rc47','Exercise one fixed platform action on an isolated snapshot-backed VE.','platform47'],
 ['inspect-rc46','inspect_rc46','Inspect the availability of fixed object families on the standalone ASM and LTM lab.','visibility46'],
 ['discard-rc46','discard_rc46','Validate and discard exact platform change and recovery commands.','platform46'],
 ['rehearse-rc46','rehearse_rc46','Apply and remove fixed reviewed objects on an empty snapshot-backed standalone lab.','rc46'],
 ['rehearse-rc45','rehearse_rc45','Validate fixed isolated LTM changes and restore the empty standalone VE.','rc45'],
 ['observe-rc41-primary','observe_rc41_primary',observe,'capture','rc41-primary'],
 ['observe-rc41-mixed','observe_rc41_mixed',observe,'capture','rc41-mixed'],
 ['observe-rc41-link','observe_rc41_link',observe,'capture','rc41-link'],
 ['observe-firewall-services','observe_firewall_services',observe,'capture','firewall-services'],
 ['observe-firewall-retests','observe_firewall_retests',observe,'capture','firewall-retests'],
 ['observe-afm-services','observe_afm_services',observe,'capture','afm-services'],
 ['observe-afm-retests','observe_afm_retests',observe,'capture','afm-retests'],
 ['observe-bound-services','observe_bound_services',observe,'capture','bound-services'],
 ['observe-bound-retests','observe_bound_retests',observe,'capture','bound-retests'],
 ['observe-dns-retests','observe_dns_retests',observe,'capture','dns-retests'],
 ['observe-combined-retests','observe_combined_retests',observe,'capture','combined-retests'],
 ['observe-asm-retests','observe_asm_retests',observe,'capture','asm-retests'],
 ['observe-asm-services','observe_asm_services',observe,'capture','asm-services'],
 ['observe-dns-services','observe_dns_services',observe,'capture','dns-services'],
 ['observe-combined','observe_combined',observe,'capture','combined'],
 ['observe-virtual-ltm','observe_virtual_ltm',observe,'capture','virtual-ltm'],
 ['observe-virtual-fixes','observe_virtual_fixes',observe,'capture','virtual-fixes'],
 ['observe-virtual-modes','observe_virtual_modes',observe,'capture','virtual-modes'],
 ['observe-virtual-options','observe_virtual_options',observe,'capture','virtual-options'],
 ['inspect-help','inspect_help','Inventory TMSH help topics and candidate fields on a standalone lab.','catalog'],
 ['observe-virtual-https','observe_virtual_https',observe,'capture','virtual-https'],
 ['observe-dns-transaction','observe_dns_transaction','Validate and discard a fixed GTM listener on the provisioned standalone DNS lab.','dns-transaction'],
 ['inspect-ilx-empty','inspect_ilx_empty','Read-only check for leftover workspaces, archives and plugins in the empty Common lab.','ilx-empty'],
 ['observe-afm','observe_afm','Validate and discard the fixed AFM address list and its consuming rule.','history-transaction','afm'],
 ['observe-historical','observe_historical',observe,'capture','historical'],
 ['observe-dns','observe_dns',observe,'capture','dns'],
 ['observe-dns-ltm','observe_dns_ltm',observe,'capture','dns-ltm'],
 ['observe-waf','observe_waf',observe,'capture','waf'],
 ['observe-waf-dns','observe_waf_dns',observe,'capture','waf-dns'],
 ['observe-apm-controls','observe_apm_controls',observe,'capture','apm-controls'],
 ['observe-ltm-access','observe_ltm_access',observe,'capture','access'],
 ['observe-ltm-bound','observe_ltm_bound',observe,'capture','bound'],
 ['observe-asm-lab','observe_asm_lab',observe,'capture','asm-lab'],
 ['validate-dual-tls','validate_dual_tls','Validate and discard a fixed isolated TLS listener with cookie persistence.','transaction','dual-tls'],
 ['validate-dual','validate_dual','Validate and discard a fixed two-network HTTP service with explicit VLAN membership.','transaction','dual'],
 ['inspect-runtime','inspect_runtime','Count standalone data links, service objects and failover prerequisites.','readiness'],
 ['observe-ltm-plain','observe_ltm_plain',observe,'capture','plain'],
 ['observe-ltm-listeners','observe_ltm_listeners',observe,'capture','listeners'],
 ['observe-rc32-ltm','observe_rc32_ltm',observe,'capture','rc32-ltm'],
 ['observe-rc33-dns','observe_rc33_dns',observe,'capture','rc33-dns'],
 ['observe-rc34-asm','observe_rc34_asm',observe,'capture','rc34-asm'],
 ['observe-rc35-afm','observe_rc35_afm',observe,'capture','rc35-afm'],
 ['observe-rc36-cross','observe_rc36_cross',observe,'capture','rc36-cross'],
 ['observe-rc38-apm','observe_rc38_apm',observe,'capture','rc38-apm'],
 ['observe-rc40-platform','observe_rc40_platform',observe,'capture','rc40-platform'],
 ['observe-operational','observe_operational',observe,'capture','operational'],
 ['observe-ltm-pools','observe_ltm_pools',observe,'capture','pools'],
 ['validate-vlan','validate_vlan','Validate and discard the fixed isolated VLAN creation.','transaction','vlan'],
 ['validate-isolated','validate_isolated','Validate and discard the fixed isolated network and HTTPS transaction.','transaction','isolated'],
 ['observe-ltm-network','observe_ltm_network',observe,'capture','network'],
 ['observe-ltm-rc29','observe_ltm_rc29',observe,'capture','rc29'],
 ['observe-ltm-repairs','observe_ltm_repairs',observe,'capture','repairs'],
 ['observe-ltm-monitors','observe_ltm_monitors',observe,'capture','monitors'],
 ['observe-ltm-web','observe_ltm_web',observe,'capture','web'],
 ['observe-ltm-variants','observe_ltm_variants',observe,'capture','variants'],
 ['observe-ltm','observe_ltm',observe,'capture',true],
 ['observe-corpus','observe_corpus',observe,'capture',false],
 ['inspect-modules','module_reads','Read module capabilities without exporting object data.','inventory'],
 ['validate-https','validate_https','Validate and discard the fixed two-node HTTPS transaction after strict offline recovery.','transaction','https'],
 ['validate-all-modeled','validate_all_modeled','Validate fixed VLAN and LTM fixtures on an empty scoped lab after strict offline rollback.','transaction',true],
 ['validate-fixture','validate_fixture','Validate a fixed node, pool and TLS virtual server on an empty scoped lab after strict offline rollback.','transaction',false],
 ['validate-empty','empty_transaction','Check standalone lab transaction syntax without staging any edits.','empty']
];
const selected=scopes.find(([scope])=>confirm===scope+'@'+host);
if(!selected)throw Error('Expected an explicit attended lab scope for this host');
const [,name,description,operation,selection]=selected;
const fixture=operation==='transaction';
const tool={name:'bigip_lab_'+name,description,inputSchema:{type:'object',properties:{},additionalProperties:false}};
const script=['probe.sh','interactive.sh','transport-probe.sh'].map(file=>readFileSync(new URL('../offline/src/'+file,import.meta.url),'utf8')).join('\n');
async function probe(){
 if(!isIPv4(host)||!/^\w[\w.-]{0,62}$/.test(account)||!/^\/[a-zA-Z0-9_./-]+$/.test(pins||''))throw Error();

 const args=['-T','-F','/dev/null','-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',
  '-oUserKnownHostsFile='+pins,'-oNumberOfPasswordPrompts=1','-oPreferredAuthentications=keyboard-interactive',
  '--',account+'@'+host];
 if(['ha94','workflow94','waf94','wafcopy94'].includes(operation)){
   if(account!=='root'||!studioEnrolled()||process.argv.length!==12)throw Error();
   const {exercise}=await import('./rc94-attended.mjs');
   return exercise(operation,host,process.argv.slice(6,9),...process.argv.slice(9));
 }
 if(operation==='recover94'){
   if(process.argv.length!==10||account!=='root'||!studioEnrolled())throw Error();
   const {rehearse}=await import('./rc94-live.mjs');
   return rehearse(host,process.argv.slice(6,9),process.argv[9],selection);
 }
 if(operation==='archive88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {archivePair}=await import('./rc88-archive.mjs');
   return archivePair(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='preserve88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {preserve}=await import('./rc88-preserve.mjs');
   return preserve(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(['capture91','compare91','recovery91','requalify91','diskcheck91','servicecheck94','growcopy94','groworiginal94','checkcopy94','checkoriginal94','appdata93','return11492','trial12492','postcapture91','postcompare91','postssl91','postcapacity91','postprovision91','postheld91','postfixes91','diskread91','capacitycheck91','provisioncheck91','reviewlist91'].includes(operation)){
   if(process.argv.length!==11||account!=='root'||!studioEnrolled())throw Error();
   const {recoverPair}=await import('./rc91-recovery.mjs');
   return recoverPair(host,pins,process.argv.slice(6,9),process.argv[9],args,process.argv[10],
    ['servicecheck94','growcopy94','groworiginal94','checkcopy94','checkoriginal94','appdata93','return11492','trial12492','postcapture91','postcompare91','postssl91','postcapacity91','postprovision91','postheld91','postfixes91'].includes(operation)?operation.slice(0,-2):
    operation==='diskread91'?'diskread':operation==='capacitycheck91'?'capacitycheck':operation==='provisioncheck91'?'provisioncheck':operation==='reviewlist91'?'reviewlist':operation==='diskcheck91'?'diskcheck':operation==='requalify91'?'requalify':operation==='capture91'?'capture':operation==='compare91'?'compare':'inspect');
 }
 if(operation==='baseline88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {pairObserver}=await import('./rc88-trial.mjs');
   const {prospectiveReceipt}=await import('../lib/rc88-prospective.mjs');
   // This read-only comparison uses the same pinned update-status diagnosis
   // as validation trials. Raw snapshots are still compared in full. Never
   // extend this diagnostic to incident retirement, restore or admission.
   const {licenseSignal}=await import('./rc88-readback.mjs');
   const {observe,samples,bind}=pairObserver(host,pins,process.argv.slice(6,9),process.argv[9],args,true);
   observe();
   const licenseSignals=[licenseSignal(...bind(0)),licenseSignal(...bind(1))];
   observe();
   return {result:'OBSERVED',purpose:'paired-baseline',licenseSignals,status:'HOLD',validationOnly:true,
    unchanged:true,quarantines:2,reentryAuthorized:false,deploymentEnabled:false,rollbackVerified:false,
    started:samples[0].started,finished:samples[1].finished,receipt:prospectiveReceipt(samples)};
 }
 if(operation==='filter91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {filterTrial}=await import('./rc91-protocol-trial.mjs');
   return filterTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='dnsanswer91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {dnsAnswerTrial}=await import('./rc91-protocol-trial.mjs');
   return dnsAnswerTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='shared91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {sharedTrial}=await import('./rc91-protocol-trial.mjs');
   return sharedTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='namespace91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {namespaceTrial}=await import('./rc91-protocol-trial.mjs');
   return namespaceTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='restore91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {restoreTrial}=await import('./rc91-protocol-trial.mjs');
   return restoreTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='monitorwarn91'||operation==='monitorfix91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {monitorTrial}=await import('./rc91-protocol-trial.mjs');
   return monitorTrial(operation.slice(0,-2),host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='quorum91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {quorumTrial}=await import('./rc91-protocol-trial.mjs');
   return quorumTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 const faststack=transportScopes.find(key=>operation===key+'91');
 if(faststack){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {faststackTrial}=await import('./rc91-protocol-trial.mjs');
   return faststackTrial(faststack,host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='gateway91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {gatewayTrial}=await import('./rc91-protocol-trial.mjs');
   return gatewayTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='tlsorder91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {tlsorderTrial}=await import('./rc91-protocol-trial.mjs');
   return tlsorderTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='transition91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {transitionTrial}=await import('./rc91-protocol-trial.mjs');
   return transitionTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='dnatwords91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {dnatwordsTrial}=await import('./rc91-protocol-trial.mjs');
   return dnatwordsTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='availability91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {availabilityTrial}=await import('./rc91-protocol-trial.mjs');
   return availabilityTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='priorityedit91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {priorityeditTrial}=await import('./rc91-protocol-trial.mjs');
   return priorityeditTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='dnat91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {dnatTrial}=await import('./rc91-protocol-trial.mjs');
   return dnatTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='backlog91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {backlogTrial}=await import('./rc91-protocol-trial.mjs');
   return backlogTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='threshold91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {thresholdTrial}=await import('./rc91-protocol-trial.mjs');
   return thresholdTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='dual91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {dualTrial}=await import('./rc91-protocol-trial.mjs');
   return dualTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='affinity91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {affinityTrial}=await import('./rc91-protocol-trial.mjs');
   return affinityTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='auto91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {autoTrial}=await import('./rc91-protocol-trial.mjs');
   return autoTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='http91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {httpTrial}=await import('./rc91-protocol-trial.mjs');
   return httpTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='edit91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {editTrial}=await import('./rc91-protocol-trial.mjs');
   return editTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='acl91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {aclTrial}=await import('./rc91-protocol-trial.mjs');
   return aclTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='order91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {orderTrial}=await import('./rc91-protocol-trial.mjs');
   return orderTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='protocol91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {protocolTrial}=await import('./rc91-protocol-trial.mjs');
   return protocolTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='transient91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {transientTrial}=await import('./rc91-transient-trial.mjs');
   return transientTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='ltm91'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {ltmTrial}=await import('./rc91-ltm-trial.mjs');
   return ltmTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='tmsh88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {allTmshTrial}=await import('./rc88-all-tmsh.mjs');
   return allTmshTrial(host,pins,process.argv.slice(6,9),process.argv[9],args,script,selection);
 }
 if(operation==='full88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {fullTrial}=await import('./rc88-full-trial.mjs');
   return fullTrial(host,pins,process.argv.slice(6,9),process.argv[9],args,selection);
 }
 if(operation==='cross88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {crossTrial}=await import('./rc88-cross-trial.mjs');
   return crossTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='predictions88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {predictionTrial}=await import('./rc88-prediction-trial.mjs');
   return predictionTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='reviews88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {reviewTrial}=await import('./rc88-review-trial.mjs');
   return reviewTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='access88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {accessTrial}=await import('./rc88-access-trial.mjs');
   return accessTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='settings88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   if(selection==='prior'){
    const {priorTrial}=await import('./rc91-prior-trial.mjs');
    return priorTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
   }
   const {settingsTrial}=await import('./rc88-settings.mjs');
   return settingsTrial(host,pins,process.argv.slice(6,9),process.argv[9],args);
 }
 if(operation==='pair88'){
   if(process.argv.length!==10||account!=='root')throw Error();
   const {pairTrial88}=await import('./rc88-trial.mjs');
   return pairTrial88(host,pins,process.argv.slice(6,9),process.argv[9],args,script);
 }
 if(operation==='drift73'||operation==='updates74'){
   if(process.argv.length!==10||account!=='root')throw Error();
   return (await import('./rc58-review.mjs')).reviewDrift(host,pins,process.argv.slice(6,9),process.argv[9],operation);
 }
 if(['baseline61','review64','disposition65','review65'].includes(operation)){
   if(process.argv.length!==10||account!=='root')throw Error();
   const raw=readFileSync(new URL('./rc58-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
   if((await import('node:crypto')).createHash('sha256').update(raw).digest('hex')!==
    '6c00b625c01b8715370e1d2d8753e4f9917235a5b755365ae8f0bd17efa06739')throw Error();
   const previous=JSON.parse(raw);
   const {review}=await import('./rc58-review.mjs');
   const pair=[host,pins,process.argv.slice(6,9),process.argv[9],undefined,previous];
   if(operation==='review65'){
    const {authorityStatus,installedBroker,reviewAuthority}=await import('../lib/disposition-broker.mjs');
    const {createHash,randomBytes}=await import('node:crypto');
    const availability=authorityStatus();
    const controller=randomBytes(32).toString('hex');
    const digest=createHash('sha256');
    for(const file of ['ve-protocol.mjs','rc65-ceremony.mjs','rc58-review.mjs','rc59-controller.mjs','rc50-journal.mjs',
     '../lib/disposition-broker.mjs','../lib/requalification.mjs','../lib/incident-retirement.mjs',
     '../lib/incident-review.mjs','../lib/execution-journal.mjs','../lib/recovery-proof.mjs']){
     digest.update(file).update(readFileSync(new URL(file,import.meta.url)));
    }
    const adapter=digest.digest('hex');
    const {guardedReview}=await import('./rc65-ceremony.mjs');
    const {labJournal}=await import('./rc57-authority.mjs');
    const {assessRequalification}=await import('../lib/requalification.mjs');
    const path=labJournal();
    let context;
    return guardedReview(path,()=>review(...pair,true,sample=>{context=sample}),result=>{
     if(labJournal()!==path)throw Error('Reinspection required');
     if(availability.policyValidated&&result.assessment.dispositions===1){
      const authority=reviewAuthority(installedBroker(),context,controller,adapter);
      result.assessment=assessRequalification(path,context,authority);
     }
     return {...result,availability};
    });
   }
   return review(...pair,operation!=='baseline61');
 }
 if(operation==='review58'||operation==='contention59'){
   if(process.argv.length!==10||account!=='root')throw Error();
   return (await import('./rc58-review.mjs')).review(host,pins,process.argv.slice(6,9),process.argv[9],
     operation==='contention59'?(await import('./rc59-pair.mjs')).pairTrial:undefined);
 }
 if(operation==='additions82'||operation==='network82'||operation==='profiles81'||operation==='editor80'||operation==='checkpoint72'||operation==='resume72'||operation==='inverse70'||operation==='prefix60'||operation==='services63'){
   const socket=process.argv[6];
   if(process.argv.length!==7||!/^\/[a-zA-Z0-9_.\/-]+$/.test(socket||''))throw Error();
   return (await import('./rc60-prefix.mjs')).prefixes(['-S',socket,'-oBatchMode=yes','-oProxyCommand=false',...args],script,['additions82','network82','profiles81','editor80','checkpoint72','resume72','inverse70'].includes(operation)?operation:operation==='services63');
 }
 if(operation==='merge82'){
   const socket=process.argv[6];
   if(process.argv.length!==7||!/^\/[a-zA-Z0-9_./-]+$/.test(socket||''))throw Error();
   const {recheck}=await import('./ve-corpus.mjs');
   const result=recheck(['-S',socket,'-oBatchMode=yes','-oProxyCommand=false',...args],selection);
   return {...result,rollbackVerified:false,deploymentEnabled:false};
 }
 if(operation==='current54'){
   const socket=process.argv[6];
   if(process.argv.length!==7||!/^\/[a-zA-Z0-9_.\/-]+$/.test(socket||''))throw Error();
   return (await import('./rc52-platform.mjs')).platform(['-S',socket,'-oBatchMode=yes','-oProxyCommand=false',...args],'verify-current');
 }
 if(operation==='platform52'){
   const [socket,ack,action]=process.argv.slice(6);
   if(ack!=='isolated-snapshot@'+host||!/^\/[a-zA-Z0-9_.\/-]+$/.test(socket))throw Error();
   return (await import('./rc52-platform.mjs')).platform(['-S',socket,'-oBatchMode=yes','-oProxyCommand=false',...args],action);
 }
 if(operation==='service49'||operation==='journal50'||operation==='pair51'){
   const [clientHost,veSocket,clientSocket,ack]=process.argv.slice(6);
   if(!isIPv4(clientHost)||clientHost===host||ack!=='isolated-snapshot@'+clientHost||
     ![veSocket,clientSocket].every(s=>/^\/[a-zA-Z0-9_.\/-]+$/.test(s||''))||veSocket===clientSocket)throw Error();
   const link=(socket,target)=>['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes',
    '-oStrictHostKeyChecking=yes','-oGlobalKnownHostsFile=/dev/null','-oUserKnownHostsFile='+pins,
    '-oUpdateHostKeys=no','-oProxyCommand=false','--',account+'@'+target];
   if(operation==='pair51'){
    const [step,side,ack2,credential]=process.argv.slice(10);
    if(ack2!=='isolated-snapshot@'+host)throw Error();
    return (await import('./rc51-pair.mjs')).paired(link(veSocket,host),link(clientSocket,clientHost),step,side,credential);
   }
   if(operation==='journal50'){
    const [site,dir,scenario]=process.argv.slice(10);
    if(site==='pair'){
     const [peer,socket,consent]=process.argv.slice(13);
     if(!isIPv4(peer)||peer===host||peer===clientHost||consent!=='isolated-snapshot@'+peer||
       !/^\/[a-zA-Z0-9_./-]+$/.test(socket)||[veSocket,clientSocket].includes(socket)||
       !['normal','failure'].includes(scenario))throw Error();
     return (await import('./rc50-journal.mjs')).pair(link(veSocket,host),link(socket,peer),link(clientSocket,clientHost),dir,scenario==='failure');
    }
    return (await import('./rc50-journal.mjs')).exercise(link(veSocket,host),link(clientSocket,clientHost),site,dir,scenario);
   }
   return (await import('./rc49-service.mjs')).exercise(link(veSocket,host),link(clientSocket,clientHost),selection);
 }
 if(operation==='pool48')return (await import('./rc48-pool.mjs')).exercise(args);
 if(operation==='platform47')return (await import('./rc47-platform.mjs')).exercise(args,process.argv[6]);
 if(operation==='visibility46')return (await import('./rc46-visibility.mjs')).visibility(args);
 if(operation==='rc46'||operation==='platform46'){
   const exercise=operation==='rc46'?(await import('./rc46-lab.mjs')).exercise:(await import('./rc46-platform.mjs')).platform;
   const group=process.argv[6],indexes=process.argv.slice(7);
   if(!/^[a-z]+(,[a-z]+)*$/.test(group)||!indexes.length||indexes.some(i=>!/^\d{1,3}$/.test(i)))throw Error();
   return exercise(args,group,indexes.map(Number));
 }
 if(operation==='rc45')return import('./rc45-lab.mjs').then(m=>m.rehearse(args,script));
 if(operation==='ilx-empty'){
   const input=['../offline/src/probe.sh','ve-ilx-empty.sh'].map(file=>readFileSync(new URL(file,import.meta.url),'utf8')).join('\n').replaceAll('\r\n','\n');
   const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
   if(r.status!==0||r.stdout!=='EMPTY_COMMON\n')throw Error();
   return {result:'INSPECTED',partition:'Common',empty:true,unchanged:true,proposalVerified:false};
 }
 if(operation==='history-transaction'){
   const commands=transactions[selection];
   if(selection!=='afm'||!commands||commands.some(c=>!/^create security firewall (address-list|rule-list) [a-zA-Z0-9_./ {}-]+$/.test(c)))throw Error();
   const input=script+`
unset LC_ALL
[[ "$mode" == PTY && "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 81
tmsh -q list sys provision ${selection} level | grep -q 'level nominal' || exit 82
tmsh -q show sys provision | awk '$1=="${selection}" && $2+$3+$4+$5>0 {ok=1} END{exit !ok}' || exit 83
[[ "$(snapshot)" == "$first" ]] || exit 84
interactive_check ${commands.map(c=>"'"+c+"'").join(' ')} || exit 85
[[ "$(snapshot)" == "$first" ]] || exit 86
`;
   const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
   if(r.status!==0||!/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}\nCLEAN\n$/.test(r.stdout))throw Error();
   return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',mode:'transaction-validate-only',
     module:selection,commands,discarded:true,unchanged:true,proposalVerified:false};
 }
 if(operation==='dns-transaction'){
   const input=script+`
unset LC_ALL
[[ "$mode" == PTY && "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 81
tmsh -q list sys provision gtm level | grep -q 'level nominal' || exit 82
bigstart status gtmd | grep -q '^gtmd .*run (pid ' || exit 83
[[ "$(snapshot)" == "$first" ]] || exit 84
interactive_check 'create gtm listener /Common/qa_dns_listener address 198.51.100.25 port 53' || exit 85
[[ "$(snapshot)" == "$first" ]] || exit 86
`;
   const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
   if(r.status!==0||!/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}\nCLEAN\n$/.test(r.stdout))throw Error();
   return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',mode:'transaction-validate-only',
     component:'gtm listener',discarded:true,unchanged:true,proposalVerified:false};
 }
 if(operation==='catalog')return import('./rc30-catalog.mjs').then(m=>m.discover(args));
 if(operation==='capture')return import('./ve-corpus.mjs').then(m=>m.recheck(args,selection));
 if(operation==='inventory'||operation==='readiness'){
   const input=['../offline/src/probe.sh',operation==='readiness'?'ve-readiness.sh':'ve-modules.sh'].map(file=>readFileSync(new URL(file,import.meta.url),'utf8')).join('\n').replaceAll('\r\n','\n');
   const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:150000,maxBuffer:8192,stdio:['pipe','pipe','inherit']});
   if(r.status!==0)throw Error();
   return operation==='readiness'?readinessReport(r.stdout):moduleReport(r.stdout);
 }
 if(fixture)return qualify(args,script,selection);
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input:script,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
 if(r.status!==0||!['INTERACTIVE_ONLY','UNCONFIRMED'].includes(r.stdout.trim())&&!/^(PTY )?17\.5\.1\.6 [0-9.]+ (nominal|minimum|dedicated) Standalone( [a-f0-9]{64}){3}$/.test(r.stdout.trim()))throw Error();
 return {result:r.stdout.startsWith('PTY ')?'PTY':r.stdout.trim().includes(' ')?'BATCH':r.stdout.trim(),unchanged:true,proposalVerified:false};
}
let phase=0;
for await(const line of createInterface({input:process.stdin})){
 const q=JSON.parse(line);
 const reply=result=>console.log(JSON.stringify({jsonrpc:'2.0',id:q.id,result}));
 if(q.jsonrpc!=='2.0')break;
 if(!phase&&q.method==='initialize'&&q.params?.protocolVersion==='2025-11-25'){
   reply({protocolVersion:'2025-11-25',capabilities:{tools:{}},serverInfo:{name:'empty-lab-test',version:'1'}});phase=1;
 }else if(phase===1&&q.method==='notifications/initialized')phase=2;
 else if(phase===2&&q.method==='tools/list')reply({tools:[tool]});
 else if(phase===2&&q.method==='tools/call'&&q.params?.name===tool.name&&JSON.stringify(q.params.arguments)==='{}'){
   console.error(new Date().toISOString(),tool.name,'started');
   try{
     const perform=async()=>operation==='disposition65'?
       await (await import('./rc65-ceremony.mjs')).collectDisposition(probe,process.argv[9]):
       operation==='review65'||operation==='archive88'?await probe():runLabOperation(operation,probe);
     const storage=operation==='growcopy94'||operation==='groworiginal94';
     const data=['ha94','workflow94','waf94','wafcopy94'].includes(operation)?
      await (await import('../lib/rc91-studio-policy.mjs')).withTrialReservation(operation,probe,{host,pins}):
      operation==='recover94'?
      await (await import('../lib/rc91-studio-policy.mjs')).withRecoveryReservation(probe,{host,pins}):
      storage?await (await import('../lib/rc91-studio-policy.mjs')).withStorageReservation(operation,probe,{host,pins}):
      await (studioEnrolled()?withStudioReservation(operation,perform,{host,pins}):
       withControllerLock(controllerJournal(),perform));
     console.error(new Date().toISOString(),tool.name,data.result);
     reply({content:[{type:'text',text:JSON.stringify(data)}],isError:fixture?!data.proposalVerified:!['BATCH','PTY','INSPECTED','OBSERVED'].includes(data.result)&&!(storage&&data.result==='SCHEDULED')});
   }catch(error){
     if(operation==='access88'){
       console.error(new Date().toISOString(),tool.name,'unconfirmed');
       const {failureLabel}=await import('./rc88-access-trial.mjs');
       reply({isError:true,content:[{type:'text',text:failureLabel(error)}]});
       break;
     }
     if(operation==='disposition65'){
       reply({isError:true,content:[{type:'text',text:'Disposition unconfirmed. Preserve both holds. Inspect the independent archive and journal before retrying.'}]});
       break;
     }
     if(['Lab controller busy or interrupted. No device change attempted.','Pending lab incident. No device change attempted.'].includes(error.message)){
       console.error(new Date().toISOString(),tool.name,'blocked');
       reply({isError:true,content:[{type:'text',text:error.message}]});
       break;
     }
     console.error(new Date().toISOString(),tool.name,'unconfirmed');
     reply({isError:true,content:[{type:'text',text:'Stop and inspect device. State unconfirmed.'}]});
   }
   break;
 }else break;
}
