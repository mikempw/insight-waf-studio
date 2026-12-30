import {pairedLtm,pairedCookie,pairedProtocol,pairedTransient,pairedOrder,pairedEdit,tmshForecast,tmshDraft,timedMonitorCleanup,timedMonitorDraft,labBase,ltmExample} from './rc91-tmsh.mjs';
import {example,recordedBatch,editorRows,profileRows,routeRows} from './recorded-batches.mjs';
import {ruleBatch,ruleModel,ruleResult} from './change-wizard.mjs';
import {generatedRecovery,boundRecovery,mergeRecovery,boundMergeRecovery,combinedConstraint,combinedAccessWarning,accessRecoveryAdvice,combinedMonitorWarning,monitorRecoveryAdvice} from './rollback-evidence.mjs';
import {documentOf,inspect as inspectPolicy} from './document.mjs';
import {modeledBaseline} from './merge-generator.mjs';
// Display only. The reverse check swaps the two documents. Leave both
// worker reports and all approval, recovery and download decisions intact.
export function policyReviewFindings(waf,recovery,original,draft){
  const rows=[],seen=new Set(),checks=new Map();
  for(const [report,reverse] of [[waf,false],[recovery,true]]){
    for(const f of report?.findings||[]){
      if(f.code!=='WAF_SCOPE'||f.level!=='REVIEW'||!['candidate','previous'].includes(f.source)){
        rows.push(f);continue;
      }
      const proposed=(f.source==='candidate')!==reverse;
      const policy=proposed?draft:original;
      const url=/^\/policy\/urls\/(0|[1-9]\d*)$/.exec(f.object);
      const fields=[],advice=[];
      if(f.object==='/policy'&&policy){
        if(Object.hasOwn(policy,'methods')){
          fields.push('methods');
          advice.push('Check the allowed HTTP methods against the application requirements.');
        }
        if(Object.hasOwn(policy,'json-profiles')){
          fields.push('json-profiles');
          advice.push('Review JSON profile names, parsing options and limits.');
        }
      }else if(url&&Object.hasOwn(policy?.urls?.[url[1]]??{},'urlContentProfiles')){
        fields.push('urlContentProfiles');
        advice.push('Check the header rule order and confirm each JSON rule points to the intended profile.');
      }
      if(!fields.length){rows.push(f);continue}
      const label=(proposed?'Draft':'Original')+' · '+f.object;
      if(seen.has(label))continue;
      seen.add(label);
      if(!checks.has(policy)){
        try{checks.set(policy,inspectPolicy(policy))}
        catch{checks.set(policy,[])}
      }
      const specific=checks.get(policy).filter(({path})=>url?
        path[0]==='urls'&&path[1]===Number(url[1])&&path[2]==='urlContentProfiles':fields.includes(path[0]));
      const hints=[...new Set(specific.map(row=>row.text))].slice(0,3);
      rows.push({...f,scopeLabel:label,message:[
        'The offline WAF check does not cover '+fields.join(' or ')+'.',
        ...hints,...advice,'Keep these settings in the policy and verify them on a sandbox BIG-IP.'
      ].join(' ')});
    }
  }
  return rows;
}
// RC.88 recorded this capacity finding before structural inverse support.
// Preserve the frozen comparison code and link only the paired example.
// The edited draft keeps its own risk verdict, native status and rollback.
export async function capacityExample(base,change,modules,tx){
  if(!['asm,ltm','apm,ltm'].includes(modules)||base!==modeledBaseline(modules)||
     tx?.strict!==true||tx.target_version!=='17.5.1.6'||tx.mode!=='merge'||tx.status!=='PASS'||
     tx.rollback_gate?.verified!==true||tx.native_verified!==false||tx.network_objects!==0||
     tx.change_report?.decision!=='BLOCK'||tx.findings?.length!==0||
     !tx.change_report.factors?.some(f=>f.code==='POOL_PRIORITY_CAPACITY'&&f.points===80)||
     typeof change!=='string'||change.length>65536||change.includes('/Common/qa_'))return false;
  const prefix=change.match(/^ltm node \/Common\/([a-zA-Z][a-zA-Z0-9-]{0,24})_/);
  if(!prefix)return false;
  const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
    x=>x.toString(16).padStart(2,'0')).join('');
  const candidate=change.replaceAll('/Common/'+prefix[1]+'_','/Common/qa_');
  const reference='76c486e72aa86c6d22df92ada58d8f45fe07a5443081f6639c250275a6987cd0';
  if(await digest(candidate)!==reference||await digest(change)!==tx.change_report.sha256?.proposal||
     await digest(base)!==tx.change_report.sha256?.baseline)return false;
  const {fullLookup}=await import('./rc88-full-lookup.mjs');
  for(const profile of ['asm,ltm','apm,ltm']){
    const r=fullLookup({version:'17.5.1.6',build:'0.0.25',modules:profile,
     baselineSha256:await digest(modeledBaseline(profile)),proposalSha256:reference});
    if(!r?.exact||r.template||r.native!=='ACCEPTED')return false;
  }
  return true;
}
const sample="#TMSH-VERSION: 17.5.1.6\nsys global-settings {\n    hostname lab.example.invalid\n}\nnet vlan /Common/frontend {\n    tag 101\n}\nltm profile http /Common/shop-http {\n    defaults-from /Common/http\n}\nltm node /Common/app01 {\n    address 192.0.2.11\n}\nltm pool /Common/blue {\n    members {\n        /Common/app01:8080 { address 192.0.2.11 }\n    }\n    monitor /Common/tcp\n}\nltm virtual /Common/shop {\n    destination /Common/198.51.100.10:443\n    ip-protocol tcp\n    pool /Common/blue\n    profiles {\n        /Common/tcp { }\n        /Common/shop-http { }\n    }\n    persist none\n    source-address-translation { type automap }\n}\n",batch="create /cli transaction\ncreate ltm node /Common/app02 address 192.0.2.12\ncreate ltm pool /Common/green monitor tcp members add {\n    /Common/app02:8080 { address 192.0.2.12 }\n}\nmodify ltm virtual /Common/shop pool /Common/green\nsubmit /cli transaction validate-only\n";
const policyText=(doc,raw=doc.raw)=>doc.root===doc.policy?'{"policy":'+raw.replace(/^\uFEFF/,'')+'}':raw.replace(/^\uFEFF/,'');
const serviceMonitorAdvice='Keep monitor creation and removal in separate transactions. In the TMOS 17.5.1.6 lab, MCPD rejected the combined HTTP and TCP service examples with 01020036. Check the forward change first, then verify removal against the resulting configuration.';
function separateRollback(tx,proposal){
  const constraint=combinedConstraint(tx);
  if(constraint||tx?.mode!=='transaction'||tx.target_version!=='17.5.1.6'||
     !timedMonitorDraft(proposal)||!generatedRecovery(tx))return constraint;
  const objects=tx.changes.filter(c=>c.action==='create'&&/^ltm monitor (?:http|tcp) /.test(c.object)).map(c=>c.object);
  return objects.length?{code:'MONITOR_BATCH_RECOVERY',nativeCode:'01020036',objects,
    combinedAllowed:false,message:serviceMonitorAdvice}:null;
}
function modeledMonitorRemoval(tx){
  const note=tx?.monitor_removal,gate=tx?.rollback_gate;
  if(note?.status!=='MODELED_REMOVAL_ONLY'||note.matches_baseline!==true||note.native_verified!==false||
     note.deployment_enabled!==false||tx.mode!=='merge'||!tx.strict||tx.native_verified!==false||
     tx.status!=='REVIEW'||tx.change_report?.decision!=='BLOCK'||gate?.status!=='BLOCKED'||gate.verified!==false||
     tx.generated_rollback?.status!=='NOT_RUN'||tx.generated_rollback.script||!Array.isArray(note.ordered_objects)||
     !tx.findings.some(f=>f.code==='MONITOR_TIMING'&&f.source==='candidate'&&note.ordered_objects.includes(f.object)))return false;
  const names=new Set(note.ordered_objects);
  return names.size===note.ordered_objects.length&&names.size===tx.changes.length&&
    tx.changes.every(c=>c.action==='create'&&names.has(c.object));
}
// Single contiguous, lossless undo for the full draft. No JSON normalization.
export function restoreDraft(before,after){
  let start=0,end=0;
  const n=Math.min(before.length,after.length);
  while(start<n&&before[start]===after[start])start++;
  while(end<n-start&&before[before.length-end-1]===after[after.length-end-1])end++;
  const restored=after.slice(0,start)+before.slice(start,before.length-end)+after.slice(after.length-end);
  if(restored!==before)throw Error('Policy restore mismatch.');
  return documentOf(restored);
}
// Display-only guidance for unrecorded access drafts. Use the object kinds
// and diagnostics of the current bound merge, never names or sample IDs.
export function accessGuidance(tx,scope){
  if(scope?.source!=='STRICT_MODEL'||tx?.mode!=='merge'||tx.strict!==true||
     tx.native_verified!==false||tx.change_report?.decision!=='BLOCK'||
     !['PASS','REVIEW'].includes(tx.status)||!scope.kinds.includes('apm'))return [];
  const changed=kind=>tx.changes.some(c=>c.object.startsWith(kind+' '));
  if(!changed('apm profile access')||!changed('apm policy access-policy'))return [];
  const rows=[],finding=code=>tx.findings.some(f=>f.code===code);
  const waf=scope.kinds.includes('asm');
  if(finding('ACCESS_LOG_DEFAULT'))
    rows.push(['Choose an APM log setting','Set log-settings on the access profile. Use log-settings { /Common/default-log-setting } only if that setting exists on the target and matches your logging requirements. Run verification again.']);
  if(scope.missing.includes('apm')||waf&&scope.missing.includes('asm')){
    const profile=waf?'APM + ASM + LTM':'APM + LTM';
    rows.push(['Check the modeled baseline','For an offline comparison, open Configuration → Use a modeled lab baseline, choose '+profile+' and click Use this baseline. Verify again. This keeps the proposal and changes only the simulation. Confirm actual provisioning separately.']);
  }
  if(changed('apm policy agent ending-deny')){
    if(!changed('apm policy customization-group'))
      rows.push(['Check the logout page','Confirm the Deny agent can use the intended logout customization group. Include that group and its reference if you need to model a custom page.']);
    rows.push(['Check the access path','Follow the start item, fallback and default ending. If a user needs access, verify an explicit authenticated path to Allow before rollout. Test denial and logout separately.']);
  }
  if(changed('ltm rule'))
    rows.push(['Test the iRule','Check which requests trigger the rule and test the access policy with the rule attached. The offline check does not run Tcl.']);
  if(waf)
    rows.push(['Check the WAF attachment','Confirm the listener uses the intended access profile and security policy. Verify authorized requests and WAF blocking together on a provisioned sandbox.']);
  if(tx.status==='PASS'&&tx.rollback_gate.verified)
    rows.push(['Modeled removal only','The inverse removed the new objects offline. Confirm the intended service is usable and test recovery on a sandbox before deployment.']);
  else
    rows.push(['Verify APM recovery','Capture the current access objects first. For a new service, undo the listener attachment before removing the profile and policy. Check shared policy items and groups for other users before removal. Verify the full inverse against the original configuration.']);
  return rows;
}
// The two columns are fixed TMSH list probes on ASM + LTM and APM + LTM.
// Their labels and command examples are checked against the paired
// shared and filter receipts. They never contribute to a verification result.
const sharedNamespaces=new Map([
  ['security log profile',['WARNING','UNEXPECTED',
    'ASM + LTM accepted create and create with delete. APM + LTM stopped both at the first command.']],
  ['security dos profile',['OK','UNEXPECTED',
    'ASM + LTM accepted create, but MCPD rejected create with delete (01070295:3). APM + LTM stopped both at the first command.']],
  ['sys url-db url-category',['OK','OK',
    'Both VEs accepted create and create with delete for two example categories.']],
  ['ltm profile analytics',['UNEXPECTED','UNEXPECTED']],
  ['ltm lsn-pool',['UNEXPECTED','UNEXPECTED']],
  ['pem policy',['UNEXPECTED','UNEXPECTED']],
  ['security anti-fraud profile',['UNEXPECTED','UNEXPECTED']],
  ['apm url-filter',['UNEXPECTED','OK',
    'APM + LTM validated the detached filters alone and with a URL category or a Client SSL profile, including removal. ASM + LTM stopped at the first command. Check APM availability and verify filtering with traffic.']],
  ['security firewall rule-list',['UNEXPECTED','UNEXPECTED']],
  ['security firewall policy',['UNEXPECTED','UNEXPECTED']],
  ['gtm datacenter',['UNEXPECTED','UNEXPECTED']],
  ['gtm pool a',['UNEXPECTED','UNEXPECTED']],
  ['gtm wideip a',['UNEXPECTED','UNEXPECTED']],
  ['asm policy',['OK','UNEXPECTED']],
  ['apm profile access',['UNEXPECTED','OK']]
]);
const listResult={OK:'list command succeeded',WARNING:'warning',UNEXPECTED:'unexpected argument or token'};
function exactReview(tx,evidence,profile){
  const record=evidence?.record,comparison=evidence?.comparison;
  if(!['asm,ltm','apm,ltm'].includes(profile)||record?.modules!==profile||
     record.version!=='17.5.1.6'||record.build!=='0.0.25'||record.exact!==true||
     record.native!=='ACCEPTED'||record.template||record.conflict||record.strict!=='REVIEW'||
     evidence.match!==true||evidence.blocked!==true||comparison?.source!=='RECORDED_VE'||
     comparison.reason!=='STRICT_REVIEW'||tx?.mode!=='merge'||tx.strict!==true||
     tx.target_version!==record.version||tx.status!=='REVIEW'||tx.native_verified!==false||
     tx.rollback_gate?.verified!==false||tx.change_report?.decision!=='BLOCK'||
     !record.proposalSha256||!record.baselineSha256||
     tx.change_report.sha256?.proposal!==record.proposalSha256||
     tx.change_report.sha256.baseline!==record.baselineSha256||
     !Array.isArray(tx.findings))return false;
  return true;
}
export function sharedGuidance(tx,evidence,profile){
  if(!exactReview(tx,evidence,profile)||!Array.isArray(tx.coverage?.gaps))return [];
  const rows=new Map();
  for(const gap of tx.coverage.gaps){
    const {kind,source,object,line}=gap;
    if(!sharedNamespaces.has(kind)||rows.has(kind)||source!=='candidate'||gap.removed!==false||
       gap.indexed_only!==true||!gap.codes?.includes('OPAQUE')||!Number.isSafeInteger(line)||line<1||
       typeof object!=='string'||!object.startsWith(kind+' ')||
       !tx.findings.some(f=>f.code==='OPAQUE'&&f.level==='REVIEW'&&f.source===source&&f.line===line&&f.object===object))continue;
    const [asm,apm,control]=sharedNamespaces.get(kind);
    rows.set(kind,{object,line,reads:'ASM + LTM · '+listResult[asm]+' / APM + LTM · '+listResult[apm],
      control:control?'Separate validation-only example. '+control:''});
  }
  return [...rows.values()];
}
// Paired TMSH list observations in rc91-ve-dnsanswer.json. These refer to
// namespaces on the original labs, never the result of a customer's query.
const gtmReads=new Set(['gtm datacenter','gtm link','gtm server',
 ...['a','aaaa','cname','mx','naptr','srv'].flatMap(k=>['gtm pool '+k,'gtm wideip '+k]),
 ...['tcp','http','https'].map(k=>'gtm monitor '+k)]);
export function hiddenDnsKinds(findings){
  return [...new Set(findings.filter(f=>f.code==='DNS_SCOPE'||f.code==='OPAQUE')
    .map(f=>f.object.split(' /')[0]).filter(k=>gtmReads.has(k)))];
}
// Display only. Keep the second profile outside the verdict, report and
// recovery controls. The caller rechecks the draft after the async lookup.
async function holdPanel(tx,evidence,draft){
  if(!exactReview(tx,evidence,draft.profile))return null;
  const {version,build}=evidence.record;
  const {pairedHold}=await import('./rc91-held.mjs');
  const pair=await pairedHold({base:draft.baseline,change:draft.proposal,modules:draft.profile,version,build});
  if(pair?.native!=='ACCEPTED')return null;
  const selected=pair.profiles.find(p=>p.modules===draft.profile);
  if(selected?.strict!=='REVIEW'||selected.recordedAt!==evidence.record.recordedAt||
     JSON.stringify(selected.findings)!==JSON.stringify(evidence.record.warnings))return null;
  const row=document.createElement('div'),details=document.createElement('details');
  row.id='vPairedHold';
  const line=(tag,value,parent=row)=>{
    const node=document.createElement(tag);node.textContent=value;parent.append(node);
  };
  line('strong','Rollback still required');
  line('p','MCPD accepted this proposal on both lab VEs for validation only. The selected model could not prove rollback. Deployment stays blocked.');
  if(pair.provisioning){
    const {group,decision}=pair.provisioning;
    const names=group.toUpperCase().replaceAll('+',' + ');
    const context=document.createElement('div');
    context.id='vModuleCheck';
    line('strong','Recorded module dry run · '+names,context);
    if(decision==='01071008:3'){
      line('strong','All 12 resource checks passed after resizing /appdata',context);
      line('p','On the APM + LTM lab, MCPD accepted and discarded all 12 requests after a restart with a 32 GiB /appdata volume. The mounted filesystem provided 32,254 whole MiB. No module was enabled or disabled.',context);
      line('strong','Check /appdata capacity before provisioning',context);
      line('p','Before the resize, MCPD rejected this combination (01071008:3) on the APM + LTM lab at 113 GiB, 114 GiB and on a temporary 124 GiB copy. It required 28,138 MB and allowed 25,115 MB.',context);
      const peer=group.split('+').filter(m=>m!=='asm').join(' + ').toUpperCase();
      line('p','The copy was still 3,023 MB short at nominal and minimum settings, even with APM removed from the dry run.',context);
      line('p','The original /appdata filesystem measured 25,717,852 KiB. Its whole MiB count matches the 25,115 MB limit. The 114 GiB disk had 40,156 MiB unallocated outside that filesystem.',context);
      line('p','Check the size of /appdata on your target. If it is too small, plan a backed-up expansion of that volume with your BIG-IP administrator. After restart, check the mounted size and repeat the module dry run.',context);
      line('strong','Compare the ASM + LTM lab',context);
      line('p','ASM was already provisioned there. MCPD accepted the '+peer+' resource request and Studio discarded it. Select the ASM + LTM lab baseline and verify again to compare the same proposal. Confirm licensing, object visibility and rollback before use.',context);
    }else{
      line('p','The lab accepted the request for nominal resources and discarded it. Check licensing and available capacity before provisioning. Verify the objects and their removal on a matching sandbox.',context);
    }
    row.append(context);
  }
  // Highlight one concrete next step. Keep the full diagnostics below.
  const current=tx.findings.filter(f=>f.source==='candidate'&&f.level==='REVIEW'&&
    f.object&&Number.isSafeInteger(f.line)&&f.line>0&&selected.findings.includes(f.code));
  const first=current.find(f=>f.code.endsWith('_REFERENCE')||f.code==='UNRESOLVED')||
    current.find(f=>f.code.endsWith('_BASELINE')||f.code==='FIRST_USE_RESIDUE')||
    current.find(f=>f.remediation)||current.find(f=>f.code!=='OPAQUE')||current[0];
  if(first){
    line('strong',first.object+' · line '+first.line+' · '+first.code);
    line('p',[first.message,first.remediation].filter(Boolean).join(' '));
  }
  const dns=hiddenDnsKinds(current);
  if(dns.length){
    const readback=document.createElement('div');
    readback.id='vDnsVisibility';
    line('strong','GTM readback unavailable',readback);
    line('p','Both lab VEs stopped at the TMSH list command for '+dns.join(', ')+'. A valid file does not establish that GTM can serve it. Check provisioning, read back each reference and verify removal on a matching GTM sandbox.',readback);
    row.append(readback);
  }
  const common=selected.findings.filter(c=>c!=='ROLLBACK_REQUIRED'&&pair.profiles.every(p=>p.findings.includes(c)));
  line('summary','Compare strict checks by lab profile',details);
  line('p','Recorded validation on '+selected.recordedAt.slice(0,10)+'. The rollback results below are offline models only.',details);
  for(const p of pair.profiles){
    const only=p.findings.filter(c=>c!=='ROLLBACK_REQUIRED'&&!common.includes(c));
    const profile=p.modules.toUpperCase().replace(',',' + ')+(p===selected?' (selected)':'');
    const result=document.createElement('p');
    line('strong',profile+' · '+(p.strict==='PASS'?'PASS · Modeled rollback only':'REVIEW · Rollback blocked'),result);
    if(only.length)result.append(document.createElement('br'),'Only on this profile · '+only.join(', '));
    details.append(result);
  }
  if(common.length)line('p','Both profiles · '+common.join(', '),details);
  line('p','No live recovery or traffic was tested. A result on another profile cannot clear this hold.',details);
  row.append(details);
  return row;
}
// A valid merge and its offline inverse do not establish ASM availability.
// Keep the separate namespace observation limited to its recorded lab scope.
function asmProvisioning(tx,evidence,profile){
  const report=tx?.change_report;
  if(tx?.mode!=='merge'||tx.strict!==true||tx.native_verified!==false||tx.target_version!=='17.5.1.6'||
     tx.forward_status!=='PASS'||report?.decision!=='BLOCK'||
     !report.factors?.some(f=>f.code==='ASM_PROVISIONING'&&f.points===80)||
     !tx.changes?.some(c=>c.object.startsWith('asm policy ')))return '';
  const {record,comparison}=evidence||{};
  const exact=profile==='apm,ltm'&&record?.modules===profile&&record.version===tx.target_version&&
    record.build==='0.0.25'&&record.exact===true&&!record.template&&!record.conflict&&
    record.native==='ACCEPTED'&&record.strict==='PASS'&&record.rollback===true&&record.eligible===false&&
    evidence.match===true&&evidence.blocked===true&&comparison?.source==='RECORDED_VE'&&
    comparison.decision==='ACCEPTED'&&comparison.reason==='RISK_BLOCK'&&comparison.match===true&&
    tx.status==='PASS'&&tx.rollback_gate?.verified===true&&record.proposalSha256&&record.baselineSha256&&
    report.sha256?.proposal===record.proposalSha256&&report.sha256.baseline===record.baselineSha256;
  const probe=exact?'The APM + LTM lab VE accepted this merge for validation. A separate TMSH list check for ASM policies on TMOS 17.5.1.6 build 0.0.25 reported an '+listResult[sharedNamespaces.get('asm policy')[1]]+'. ':'';
  return probe+'Confirm ASM provisioning on the intended target. Read back the policy and test WAF enforcement on a matching sandbox before deployment. Modeled removal alone cannot establish policy availability.';
}
// Applied trials of the RC.34 HTTP/cookie declaration disagreed with the
// requested setting. Never normalize the bytes used for evidence matching.
const detachedWaf='In a separate TMSH create test, creating a detached policy produced disabled mode. A file merge of the same policy on one VE resulted in blocking even without a listener. Check the policy attachment separately and test allowed and violating requests to verify enforcement.';
function wafReadbackHold(tx){
  const proposal=tx?.change_report?.sha256?.proposal;
  const detached=proposal==='00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf';
  if(!detached&&proposal!=='7f79c00b46c9c71c5bda55c85d7c90b06652edced49b90aee77aa56f7631bcbb')return null;
  if(tx?.mode!=='merge'||tx.target_version!=='17.5.1.6'||tx.native_verified!==false||
     tx.strict!==true)return null;
  return {proposal,version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',source:'RECORDED_VE',
    requested:'disabled',observed:'enabled',readings:detached?2:4,targets:detached?1:2,exportModeCompared:true,enforcementMode:'blocking',
    blocked:true,deploymentEnabled:false,trafficVerified:false,
    message:(detached?'One ASM + LTM lab VE on TMOS 17.5.1.6 build 0.0.25 accepted this detached file merge requesting blocking-mode disabled. Without a listener, it reported enabled in TMSH and enforcementMode set to blocking in the full JSON policy export. ':'Both ASM + LTM lab VEs on TMOS 17.5.1.6 build 0.0.25 accepted this merge requesting blocking-mode disabled. After application, both reported enabled in TMSH and enforcementMode set to blocking in the full JSON policy export. ')+
      'Keep the change blocked. On a matching sandbox, run tmsh list asm policy /Common/qa_guard blocking-mode and compare it with the exported policy. '+detachedWaf};
}
// An edited declaration can merit a warning even if only its whitespace
// changed. It cannot inherit another proposal's recorded readback.
function disabledWafDraft(tx,proposal){
  if(tx?.mode!=='merge'||!tx.changes?.some(c=>c.object?.startsWith('asm policy ')&&c.fields?.includes('blocking-mode')))return false;
  // Braces in comments are not stanza boundaries. Inspect a temporary
  // copy only, leaving the evidence digest and exported proposal intact.
  const text=proposal.replace(/(^|[ \t\r\n\f])#[^\n]*/g,'$1');
  for(const [,body] of text.matchAll(/^[ \t]*asm[ \t]+policy[ \t]+[^\s{}]+[ \t]*\{([^{}]*)\}/gm)){
    if(/(?:^|\s)blocking-mode[ \t]+disabled(?=\s|$)/.test(body))return true;
  }
  return false;
}
// Keep the archived RC.30 forward decision and the present inverse replay
// distinct. Neither can establish WAF enforcement on the target.
function inactiveWafHistory(tx,evidence,draft){
  const {record,comparison}=evidence||{};
  const report=tx?.change_report;
  if(draft.profile!=='asm,gtm,ltm'||record?.modules!==draft.profile||record.version!=='17.5.1.6'||
     record.build!=='0.0.25'||!record.exact||record.template||record.conflict||record.eligible!==false||
     record.native!=='ACCEPTED'||record.strict!=='REVIEW'||record.rollback!==false||
     !record.warnings?.includes('ASM_ASSOCIATION')||!record.warnings.includes('ROLLBACK_REQUIRED')||
     evidence.match!==true||evidence.blocked!==true||comparison?.source!=='RECORDED_VE'||
     comparison.decision!=='ACCEPTED'||comparison.reason!=='RISK_BLOCK'||comparison.strict!=='PASS'||
     tx?.mode!=='merge'||tx.native_verified!==false||tx.target_version!==record.version||
     tx.status!=='PASS'||tx.strict!==true||!mergeRecovery(tx)||report?.decision!=='BLOCK'||
     !report.factors.some(f=>f.code==='ASM_ASSOCIATION'&&f.points===80)||
     !record.proposalSha256||!record.baselineSha256||report.sha256?.proposal!==record.proposalSha256||
     report.sha256.baseline!==record.baselineSha256)return '';
  return 'The archived offline check left rollback under review. This run generated an inverse and restored the modeled baseline. The ASM policy is inactive, so deployment stays blocked.'+
    (disabledWafDraft(tx,draft.proposal)?' The draft requests blocking disabled. Confirm the effective mode after activation.':'')+
    (record.warnings.includes('ASM_LOG_REVIEW')?' Verify log delivery separately.':'')+
    ' This check did not test traffic or live rollback.';
}
// Explain one local merge using its parsed action. Missing stanzas, opaque
// bodies and an unchanged setting need different recovery instructions.
export function settingGuidance(tx){
  if(tx?.mode!=='merge'||tx.strict!==true||tx.native_verified!==false||
     !['PASS','REVIEW'].includes(tx.status)||tx.changes?.length!==1)return null;
  const {object,action}=tx.changes[0];
  const sslo=object==='sys provision sslo';
  const fields=object==='sys ntp'?'the complete servers list':
    object==='sys url-db download-schedule urldb'?'the current schedule status':
    object==='analytics global-settings'?'offbox-protocol, offbox-tcp-addresses and offbox-tcp-port':
    sslo?'the current SSLO provisioning level':null;
  if(!fields)return null;
  const gate=tx.rollback_gate,net=tx.change_report?.net_changes;
  if(action==='unchanged'&&net===0&&gate?.status==='NO_CHANGE'&&gate.required===false&&gate.verified===false)
    return {title:'Setting already matches',
      detail:'Confirm '+fields+' on the target. If it still matches, omit this setting from the proposal.'+
        (sslo?' Leave SSLO at its current level. Do not disable it as an undo step.':''),
      rollback:'No change to reverse in this model. No rollback commands were verified.'};
  if(net!==1||!['create','update'].includes(action))return null;
  if(action==='update'&&!sslo&&tx.status==='PASS'&&mergeRecovery(tx))
    return {title:'Setting restored in the model',
      detail:'The inverse restored '+fields+' in the supplied baseline. A check on an excerpt covers only that excerpt. Confirm the full configuration and appliance recovery separately.'};
  if(gate?.status!=='BLOCKED'||gate.verified!==false||tx.change_report?.decision!=='BLOCK')return null;
  const missing=action==='create';
  const version=tx.target_version==='17.5.1.6'?'':
    'This check needs TMOS 17.5.1.6. Use the version header from the original device export. ';
  const guidance=sslo?'First provisioning can interrupt service and leave an entry behind. Keep this change on hold until you have rehearsed full recovery on a matching sandbox.':
    'For a separate check, load a local excerpt with the original version header, actual nominal sys provision entries (LTM with ASM or APM) and the complete current setting. Verify one setting at a time. An excerpt cannot clear the full file.';
  return {title:missing?'Setting absent from the file':'Check the original setting',
    detail:version+(missing?'An effective default cannot establish a prior stanza. ':'')+
      'Read back '+fields+' from the target. Never substitute lab values. '+guidance,
    rollback:sslo?'No verified inverse. Do not infer a disable command from the original level.':
      'No verified inverse. A merge needs an explicit prior setting in a supported baseline. Check the original file and rerun verification.'};
}
// Only the strict transaction can establish an inverse. The prior lab runs
// checked command acceptance separately from the stanzas supplied here.
function transactionSetting(proposal,tx){
  const objects=proposal.match(/^[ \t]*modify[ \t]+(?:sys[ \t]+(?:ntp|url-db[ \t]+download-schedule[ \t]+urldb|provision[ \t]+sslo)|analytics[ \t]+global-settings)(?=\s|$)/gm);
  if(!objects)return null;
  if(objects.some(o=>o.endsWith('sslo')))return {title:'SSLO provisioning held',
    detail:'The prior lab check only read SSLO settings. First provisioning can interrupt service and leave an entry behind. Do not infer a disable command. Rehearse full recovery separately.'};
  const object=objects[0].trim().split(/\s+/).slice(1).join(' ');
  const fields=object==='sys ntp'?'the complete NTP servers list':object==='analytics global-settings'?
    'offbox-protocol, offbox-tcp-addresses and offbox-tcp-port':'the URL database schedule status';
  const pair=object==='sys ntp'?['servers none','servers replace-all-with { time.example.invalid }']:
    object==='analytics global-settings'?['offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
      'offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514']:
    ['status true','status false'];
  const [a,b]=pair.map(fields=>'modify '+object+' '+fields);
  const command=proposal.replace(/\r?\n$/,'');
  const undo=command===a?b:command===b?a:null;
  const report=tx?.change_report;
  if(undo&&tx?.generated_rollback?.script===undo+'\n'&&tx.target_version==='17.5.1.6'&&tx.staged_count===1&&
     tx.changes?.length===1&&tx.changes[0].object===object&&tx.changes[0].action==='update'&&
     typeof tx.scope==='string'&&tx.scope&&report?.decision==='BLOCK'&&
     report.factors?.some(f=>f.code==='PLATFORM_RECOVERY'&&f.points===80)&&generatedRecovery(tx)){
    return {title:'Explicit setting restored offline',
      detail:'The inverse restored '+fields+' in your supplied baseline. '+tx.scope+' Deployment stays blocked.',
      observation:'Both lab VEs (ASM + LTM and APM + LTM) accepted these commands for validation only on TMOS 17.5.1.6 build 0.0.25. All transactions were discarded. '+
        (object==='sys ntp'?'The lab NTP stanza was empty.':'The lab configuration omitted this stanza.')+
        ' The checks did not verify your baseline, live rollback or service behavior.'};
  }
  return {title:'Check the prior setting',
    detail:'Load a local excerpt with the original TMOS 17.5.1.6 header, nominal LTM and ASM or APM provisioning, and one explicit current stanza for '+fields+'. Never infer missing values from defaults or lab data. Check one unwrapped modify command at a time. An excerpt covers only that excerpt.'};
}
function inspect(mode,base,change,target='',flow){
  return new Promise((resolve,reject)=>{
    const worker=new Worker('/offline-worker.js');
    const timer=setTimeout(()=>finish(null),90000);
    function finish(r){
      clearTimeout(timer);worker.terminate();
      if(!r?.status||r.error)reject(Error('Offline check unavailable. Check file size and browser WebAssembly support.'));
      else resolve(r);
    }
    worker.onmessage=e=>finish(e.data);worker.onerror=()=>finish(null);
    worker.postMessage({mode,base,change,target,network:'',strict:mode===7||mode===1||mode===8||mode===9,...(flow?{flow}:{})});
  });
}
const inspectPrefix=(base,change)=>inspect(7,base,change,"17.5.1.6");
// The audit exercises the same routing as the editor with DOM rendering omitted.
// A comparison can annotate a refusal, never change the transaction decision.
export async function reviewComparisons(baseline,proposal,labProfile,tx,evidence,render=(panel,row)=>panel(row)){
  let diagram=null;
  const access=proposal.includes('ltm virtual /Common/path91_vip ');
  const iroute=proposal.includes('ltm virtual /Common/ir91_vip ');
  const gateway=/ltm virtual \/Common\/(?:gw91|vsix91)_vip /.test(proposal);
  const dnswaf=proposal.includes('ltm virtual /Common/waf91_vip ')&&proposal.includes('gtm wideip a ');
  const edge=proposal.includes('ltm virtual /Common/edge91_vip ')||proposal.includes('ltm virtual /Common/orders91_vip ');
  const admin=edge&&proposal.includes('ltm node /Common/edge91_a ');
  const fireports=proposal.includes('ltm virtual /Common/ports91_vip ');
  const methods=proposal.includes('ltm virtual /Common/method91_vip ');
  const health=proposal.includes('ltm pool /Common/health91_pool ');
  const sni=proposal.includes('ltm virtual /Common/sni91_vip ')||proposal.includes('ltm virtual /Common/tls91_vip ');
  const h2=/ltm virtual \/Common\/(?:h2lab|h2r|fplab|fpcontrol|h2mode|h2extra)_vip /.test(proposal);
  if(access||iroute||gateway||dnswaf||edge||health||sni||h2||fireports||methods||proposal.includes('gtm wideip a /Common/site91.example.invalid ')){
    try{
      const ui=access?await import('./rc91-access-builder.mjs'):
        iroute?await import('./rc91-iroutes-builder.mjs'):
        gateway?await import('./rc91-gateways-builder.mjs'):
        dnswaf?await import('./rc91-dnswaf-builder.mjs'):
        admin?await import('./rc91-availability-builder.mjs'):
        edge?await import('./rc91-edge-builder.mjs'):
        fireports?await import('./rc91-fireports-builder.mjs'):
        methods?await import('./rc91-methods-builder.mjs'):
        h2?await import('./rc91-h2-builder.mjs'):
        sni?await import('./rc91-sni-builder.mjs'):
        health?await import('./rc91-health-builder.mjs'):await import('./rc91-sites-builder.mjs');
      const [lookup,panel,compare]=access?[ui.accessForInputs,ui.accessReview,ui.accessComparison]:
        iroute?[ui.irouteForInputs,ui.irouteReview,ui.irouteComparison]:
        gateway?[ui.gatewayForInputs,ui.gatewayReview,ui.gatewayComparison]:
        dnswaf?[ui.dnswafForInputs,ui.dnswafReview,ui.dnswafComparison]:
        admin?[ui.adminForInputs,ui.adminReview,null]:
        edge?[ui.edgeForInputs,ui.edgeReview,ui.edgeComparison]:
        fireports?[ui.fireportsForInputs,ui.fireportsReview,null]:
        methods?[ui.methodsForInputs,ui.methodsReview,null]:
        h2?[ui.h2ForInputs,ui.h2Review,null]:
        sni?[ui.sniForInputs,ui.sniReview,null]:
        health?[ui.healthForInputs,ui.healthReview,ui.healthComparison]:
        [ui.sitesForInputs,ui.sitesReview,ui.sitesComparison];
      const row=lookup(baseline,proposal,labProfile);
      if(row){
        diagram={panel:render(panel,row),local:!!row.request};
        if(compare&&(evidence?.match||health&&row.probe&&evidence?.timingWarning)&&
           evidence.blocked&&!evidence.comparison?.review?.correction){
          const alternative=await compare(baseline,proposal,labProfile);
          if(alternative)evidence.serviceAlternative=alternative;
        }
      }
    }catch{/* A missing service diagram cannot change verification. */}
  }
  if(evidence?.match&&evidence.comparison?.reason==='RISK_BLOCK'&&evidence.record.native==='ACCEPTED'){
    const {correctionRisk}=await import('./rc88-accepted-review.mjs');
    const code=correctionRisk(proposal,labProfile);
    if(code&&tx.change_report.factors.some(f=>f.code===code&&f.points===80))evidence.trafficCorrection=true;
  }
  const capacity=evidence?.match&&evidence.record.native==='ACCEPTED'&&
    (tx.findings.some(f=>f.code==='POOL_PRIORITY_CAPACITY')||
     tx.change_report.factors.some(f=>f.code==='NO_BACKEND'||f.code==='POOL_PRIORITY_CAPACITY'));
  const trafficReview=evidence?.match&&evidence.blocked&&evidence.record.native==='ACCEPTED'&&
    ['STRICT_REVIEW','RISK_BLOCK'].includes(evidence.comparison?.reason)&&/ltm virtual \/Common\/(h2lab|h2r|h2extra|h2mode|fplab|fpcontrol)_vip /.test(proposal);
  const retainedPort=evidence?.match&&evidence.blocked&&evidence.record?.exact&&
    evidence.record.native==='ACCEPTED'&&evidence.comparison?.reason==='RISK_BLOCK'&&
    tx.change_report.factors.some(f=>f.code==='DNAT_PORT_MISMATCH'&&f.points===80);
  if(retainedPort||trafficReview||capacity||evidence?.blocked&&(evidence?.timingWarning||
     evidence?.match&&['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(evidence.record.native))&&
     !evidence.comparison?.review?.correction&&!evidence.serviceAlternative){
    try{
      const {serviceComparison,familyComparisons,comparisonGuidance,capacityComparison,transportReviewComparison,dnatComparison}=await import('./rc91-service-comparison.mjs');
      const alternative=await (retainedPort?dnatComparison:trafficReview?transportReviewComparison:capacity?capacityComparison:serviceComparison)(baseline,proposal,labProfile);
      if(alternative)evidence.serviceAlternative=alternative;
      else if(evidence.match&&evidence.comparison.reason==='RECORDED_REJECTION'){
        const choices=await familyComparisons(baseline,proposal,labProfile);
        if(choices.length===2)evidence.familyAlternatives=choices;
        else evidence.comparisonGuidance=await comparisonGuidance(baseline,proposal,labProfile);
      }
    }catch{/* A missing comparison cannot change the original decision. */}
  }
  return diagram;
}

import {planActions} from './plan-actions.mjs';
export function verification({$,work,api,secured,host,download,livePlans}){
  const dialog=$('verifyDialog'),commands=$('vBatch');
  let staged=null,planView=false,labProfile=null,exportInputs=null,editSession=null;
  const merging=()=>!planView&&$('vFormat').value==='merge';
  let headerlessFile=null;
  const localTarget=()=>headerlessFile===base&&base&&!snapshot&&!editSession&&!merging()&&
    $('vTargetRelease').value==='17.5.1.6'?'17.5.1.6':'';
  function format(){
    $('vTargetChoice').hidden=!base||base!==headerlessFile||!!snapshot||!!editSession||merging();
    $('vFormatLabel').hidden=planView;
    $('vCommandsLabel').hidden=merging();
    $('vAclBuilder').hidden=planView||merging();
    $('vEditBuilder').hidden=planView||merging();
    $('vHttpBuilder').hidden=planView||merging();
    $('vPriorityBuilder').hidden=planView||merging();
    $('vAvailabilityBuilder').hidden=planView||merging();
    $('vFaststackBuilder').hidden=planView||merging();
    $('vFaststackRollback').hidden=planView||merging()||!editSession?.faststack;
    $('vLoadedUndo').hidden=planView||merging()||!editSession?.undo||!!editSession?.faststack;
    $('vLoadedUndoText').textContent=editSession?.undo||'';
    $('vMergeBox').hidden=!merging();
    $('vSuggestion').hidden=planView||merging()||!snapshot||!$('vPool').options.length;
    $('vInspect').disabled=busy||merging();
    if(merging())text('vResult','The trusted comparison accepts scoped TMSH only. Configuration merges stay local.');
  }
  // Expiring or consuming a comparison token does not make its LTM export complete.
  let base='',partialLtm=false,snapshot=null,report=null,generation=0,busy=false,reading=false,deadline;
  const text=(id,s)=>$(id).textContent=s;
  const mark=(id,s,m='')=>{text(id,s);$(id).dataset.mark=m};
  const pane=id=>{
    if(id==='vQualification'&&!$('vQualification').childElementCount){
      const root=$('vQualification');
      root.textContent='Loading offline evidence...';
      Promise.all([import('./qualification.mjs'),import('./qualification-data.mjs')])
        .then(async([ui,data])=>{
          ui.dashboard(root,data.default,planView?null:openReview);
          const summary=root.querySelector('[data-pair-summary]');
          if(!summary)return;
          if(!planView){
            const catalog=document.createElement('div');
            catalog.id='vReviewCatalog';
            summary.after(catalog);
            import('./rc88-review-catalog.mjs').then(({mountCatalog})=>mountCatalog(catalog,
              async(profile,baseline,proposal)=>{
                if(planView||busy||reading||!catalog.isConnected||!dialog.open||root.hidden)return false;
                if((base||commands.value||$('vMerge').value)&&
                  !confirm('Replace the current configuration inputs with this lab baseline and example?'))return false;
                useLab(profile,baseline,proposal);
                await run();
                return true;
              })).catch(()=>{catalog.textContent='Unable to load the offline review catalog.'});
          }
          try{
            const {reviewSummary}=await import('./rc88-paired.mjs');
            summary.textContent=reviewSummary(data.default);
          }catch{summary.textContent='Paired VE evidence unavailable. Keep the original recovery holds.'}
        })
        .catch(()=>{root.textContent='Evidence unavailable. Reopen to retry.'});
    }
    for(const b of dialog.querySelectorAll('[data-v]')){
      $(b.dataset.v).hidden=b.dataset.v!==id;
      b.setAttribute('aria-pressed',String(b.dataset.v===id));
    }
    dialog.scrollTop=0;
  };
  function item(title,value){
    const row=document.createElement('div'),h=document.createElement('strong'),p=document.createElement('p');
    h.textContent=title;p.textContent=value;row.append(h,p);$('vItems').append(row);
    return row;
  }
  // Present the worker's DNS advisory even when an imported inventory
  // allows modeled removal. Only an exact lab review carries a receipt.
  function dnsAnswerRisk({tx,mergeForecast,recordedMerge},profile,highlighted){
    if(mergeForecast?.source!=='STRICT_MODEL'||!mergeForecast.kinds.includes('gtm')||
       !['PASS','REVIEW'].includes(tx.status))return;
    const risks=tx.change_report.factors.filter(f=>['DNS_EMPTY_ANSWER','DNS_FALLBACK_ONLY'].includes(f.code));
    if(!risks.length)return;
    const {record,comparison}=recordedMerge||{};
    const validated=recordedMerge?.match&&record?.exact&&record.native==='ACCEPTED'&&record.modules===profile&&
      comparison?.source==='RECORDED_VE'&&comparison.decision==='ACCEPTED'&&
      record.baselineSha256===tx.change_report.sha256.baseline&&record.proposalSha256===tx.change_report.sha256.proposal;
    const scope=validated?'The lab merge validated configuration only. ':'Offline model only. ';
    // A pool edit can affect an existing Wide IP outside the change list.
    // Only name a single owner in a recorded, fresh lab configuration.
    const wide=tx.changes.filter(c=>c.object.startsWith('gtm wideip '));
    const subject=validated&&wide.length===1&&risks.length===1?' · '+wide[0].object:'';
    const row=item('DNS answer risk'+subject,scope+'No DNS query was sent. TMM responses and failover remain unverified.');
    row.id='vDnsAnswers';
    for(const factor of risks){
      const fallback=factor.code==='DNS_FALLBACK_ONLY';
      const heading=document.createElement('strong'),next=document.createElement('p');
      heading.textContent=(fallback?'Fixed fallback only':'Empty pools')+' · '+factor.code;
      next.textContent=factor.reason+(fallback?
        ' For health-based failover, configure monitored members and test outage and recovery.':
        ' Add the intended members, check their health and query the configured record type over UDP and TCP.');
      row.append(heading,next);
      highlighted.add(factor);
    }
  }
  function firewallVisibility({tx,mergeForecast,recordedMerge,preflight},profile,highlighted,openTrace){
    if(mergeForecast?.source!=='STRICT_MODEL'||tx.status!=='REVIEW')return;
    const guidance={
      AFM_STAGE_ONLY:['Staged policy only','Compare staged matches with the intended policy before enabling enforcement.'],
      AFM_ENFORCEMENT_UNVERIFIED:['Enforced policy requested','Check rule order, exceptions and the default action on the intended listener.'],
      AFM_BOTH_MODES:['Enforced and staged policies','Compare the same request against both policies. A staged match does not override the enforced policy.'],
      AFM_NO_LISTENER:['No listener reference found','Confirm whether these objects are shared before changing or removing them.']
    };
    const factors=tx.change_report.factors.filter(f=>Object.hasOwn(guidance,f.code));
    if(factors.length!==1)return;
    const [risk]=factors,[title,advice]=guidance[risk.code];
    const row=item('AFM · '+title,risk.code+' · '+risk.reason);
    row.id='vFirewallVisibility';
    highlighted.add(risk);
    const limits=document.createElement('p');
    const scope=exactReview(tx,recordedMerge,profile)?'The lab merge validated configuration only. ':'Offline model only. ';
    limits.textContent=advice+' '+scope+'TMM enforcement and traffic delivery remain unverified.';
    row.append(limits);
    if(openTrace&&risk.code!=='AFM_NO_LISTENER'&&preflight?.prediction!=='REJECTION_RISK'){
      const button=document.createElement('button');
      button.type='button';button.textContent='Open request trace';
      button.setAttribute('aria-controls','vFlow');
      button.onclick=openTrace;
      row.append(button);
    }
  }
  const state=()=>work.state();
  function httpChoice(){
    const kind=$('vHttpService')?.value;
    return kind==='original'?$('vHttpCase')?.value:kind;
  }
  // Keep lossless policy bytes outside the exported report. A workspace
  // operation may replace a document or edit its raw text during a check.
  function captureInputs(){
    const {doc,original}=planView?{}:state();
    const merge=merging();
    return {merge,plan:planView,baseline:base,profile:labProfile,proposal:merge?$('vMerge').value:commands.value,
      httpChoice:!merge&&editSession?.http?httpChoice():null,
      trafficScenario:!merge&&editSession?.traffic?$('vPriorityScenario')?.value:null,
      suppliedUndo:!merge&&editSession?.faststack?$('vFaststackUndo').value:null,
      doc,original,draftRaw:doc?.raw,originalRaw:original?.raw};
  }
  function sameInputs(saved){
    if(!saved)return false;
    const current=captureInputs();
    return Object.keys(current).every(key=>current[key]===saved[key]);
  }
  function lock(value){
    busy=value;
    $('vReviewDrafts').inert=value;
    $('vPairDrafts').inert=value;
    $('vTripleDrafts').inert=value;
    $('vStackDrafts').inert=value;
    $('vSelectionDrafts').inert=value;
    $('vRoutingDrafts').inert=value;
    $('vMethodsDrafts').inert=value;
    $('vWafDrafts').inert=value;
    $('vFirewallDrafts').inert=value;
    $('vFireportsDrafts').inert=value;
    $('vAclDrafts').inert=value;
    $('vEditDrafts').inert=value;
    $('vHttpDrafts').inert=value;
    $('vPriorityDrafts').inert=value;
    $('vAvailabilityDrafts').inert=value;
    $('vFaststackDrafts').inert=value;
    $('vFaststackUndo').disabled=value;
    $('vTierDrafts').inert=value;
    $('vAdminDrafts').inert=value;
    $('vHealthDrafts').inert=value;
    $('vSniDrafts').inert=value;
    $('vH2Drafts').inert=value;
    $('vHttpOptionsDrafts').inert=value;
    $('vPersistenceDrafts').inert=value;
    $('vSnatDrafts').inert=value;
    $('vSitesDrafts').inert=value;
    $('vDnswafDrafts').inert=value;
    $('vIrouteDrafts').inert=value;
    $('vGatewayDrafts').inert=value;
    $('vEdgeDrafts').inert=value;
    $('vAccessDrafts').inert=value;
    $('vRemedyDrafts').inert=value;
    for(const id of ['vInspect','vUseLab','vLabProfile','vExample','vTryExample','vTryFix','vGenerate','vKind','vPrefix','vFirst','vSecond','vVip','vFile','vTargetRelease','vBatch','vMergeFile','vMerge','vFormat','vSample','vRecorded','vLtmTrial','vRun','vClear','verifyClose','vReturn'])$(id).disabled=value;
    $('vIP').disabled=value;format();
    enableSend();
  }
  function enableSend(){
    $('vSend').disabled=!!(busy||!snapshot||!report?.sendable||$('vIP').value!==host()||Date.now()>=snapshot.expires);
  }
  function invalidate(){
    generation++;report=null;exportInputs=null;text('vInputError','');
    $('vDownloadConf').hidden=$('vDownloadConf').disabled=true;
    $('vSave').disabled=$('vSaveUndo').disabled=$('vSavePolicy').disabled=true;
    $('vItems').replaceChildren();$('vSendBox').hidden=true;$('vIP').value='';
    for(const id of ['vScript','vPayload','vResult'])text(id,'');
    const doc=planView?null:state().doc;
    $('vScope').hidden=!planView;
    text('vScope',planView?'Load your original bigip.conf and choose Verify offline. To edit these commands, go back to the plan. WAF drafts stay separate.':'');
    text('vJSON',doc?.policy?doc.raw:'');
    text('vPolicyName',doc?.policy?doc.policy.name:doc?'XML cannot be verified here. Open a declarative JSON policy.':'No policy draft. Configuration checks work independently.');
    text('vReverse','Verify the batch to generate and replay reverse commands.');
    text('vCheckpoint','Verify a policy draft to check its original JSON.');
    mark('vTx',base?'Pending':'No baseline');mark('vWaf',planView?'Outside plan':doc?'Pending':'No draft');mark('vBack','Required');mark('vRisk','Pending');mark('vNative','Not run');
    mark('vState','Checks needed');enableSend();
  }
  function pendingMerge(kind){
    $('vPendingMerge').hidden=!kind;
    if(!kind)return;
    invalidate();
    text('vPendingNote',kind==='comparison'?
      'Your selection is pending. Choose Check this version offline to replace the draft and verify it.':kind==='review'?
      'Your review edits are pending. Choose Check original or Check alternative to update the editor.':kind==='profile'?
      'The selected profile has not been applied. Choose Use this baseline before verifying.':
      'Your generator edits have not changed the proposal. Choose Generate and verify offline to apply them.');
  }
  function keepMerge(){
    pendingMerge(null);
    if(labProfile)$('vLabProfile').value=labProfile;
    $('vMerge').focus();
  }
  $('vKeepMerge').onclick=keepMerge;
  $('vLabProfile').onchange=()=>pendingMerge('profile');
  // Keep address drafts independent even when someone types the other
  // template's default address or visits a DNS example in between.
  const firstAddress={service:$('vFirst').defaultValue,node:'192.0.2.37'};
  for(const id of ['vPrefix','vFirst','vSecond','vVip'])$(id).oninput=()=>{
    if(id==='vFirst')firstAddress[$('vKind').value]=$('vFirst').value;
    pendingMerge('generator');
  };
  function reset(){
    headerlessFile=null;
    $('vTargetRelease').value='';
    pendingMerge(null);
    editSession=null;
    $('vFaststackUndo').value='';
    partialLtm=false;
    labProfile=null;
    $('vFormat').value='tmsh';$('vMerge').value='';$('vMergeFile').value='';format();
    clearTimeout(deadline);snapshot=null;$('vSuggestion').hidden=true;$('vPool').replaceChildren();base='';commands.value='';$('vFile').value='';
    text('vBaseline','No baseline selected');text('vProfile','');invalidate();
  }
  function clear(){reset();dialog.close()}
  function policyDiff(waf){
    const before=state().original.policy,after=state().doc.policy;
    item('Enforcement mode',(before.enforcementMode||'unspecified')+' → '+(after.enforcementMode||'unspecified'));
    item('Blocking overrides',(waf.disabled_blocks??0)+' disabled, '+(waf.omitted_blocks??0)+' omitted. Review template defaults for omitted overrides.');
    if(waf.signature_changes){
      const {omitted,disabled,staged,inherited}=waf.signature_changes;
      item('Signature overrides',omitted+' omitted or moved, '+disabled+' disabled, '+staged+' staged, '+inherited+' returned to inherited settings.');
      item('URL restrictions',waf.url_denials_removed+' explicit URL denials removed or changed.');
    }
    for(const c of (waf.block_changes||[]).slice(0,30))item(c.violation,c.change);
    item('Policy verification scope','The offline check compares the current JSON draft to the original. A trusted TMSH check covers commands only. Test traffic separately in sandbox replay.');
  }
  // Compare the lab alternative in a separate worker. Preserve the draft,
  // original results and all download and deployment gates.
  // Keep the simulated request out of the draft, original worker and
  // rollback downloads. The comparison belongs to one accepted correction.
  function offerCorrectionRequest(box,current,baseline,correction,tx,timing){
    const listeners=[...correction.text.matchAll(/^ltm virtual (\/Common\/\w+) \{ destination \/Common\/([0-9.]+):(\d+) /gm)];
    if(listeners.length!==1)return;
    const [,name,destination,port]=listeners[0];
    const request=JSON.stringify({source:'192.0.2.17',destination,port:Number(port),protocol:'tcp',
      hostname:'shop.example.invalid',uri:'/shop'});
    const button=document.createElement('button'),detail=document.createElement('p');
    button.type='button';
    button.textContent='Simulate a client request';
    detail.textContent='Test the alternative on '+destination+':'+port+' offline. No traffic leaves this browser.';
    box.append(button,detail);
    button.onclick=async()=>{
      if(!current()||busy||reading){
        detail.textContent='Verify the current proposal again before testing this request.';
        return;
      }
      button.disabled=true;
      const undo=tx.rollback_gate?.verified&&tx.generated_rollback?.script;
      try{
        const trial=await inspect(undo?9:1,baseline,correction.text,undo?'17.5.1.6\n'+undo:'17.5.1.6',request);
        if(!current()||!detail.isConnected||trial.native_verified!==false||trial.applied||
           trial.mode!=='merge'||trial.strict!==true||
           trial.change_report?.sha256?.proposal!==correction.sha256||
           trial.change_report.sha256.baseline!==tx.change_report.sha256.baseline||
           trial.flow?.after?.virtual!==name||trial.flow.before?.outcome!=='NO_MATCH')throw Error();
        const {after,rollback,status}=trial.flow;
        const matched=timing&&undo&&trial.status==='PASS'&&trial.rollback_gate.verified&&
          trial.manual_rollback?.matches_baseline&&status==='CHANGED'&&after.outcome==='POOL'&&
          after.pool&&rollback?.matches_modeled_path&&rollback.trace?.outcome==='NO_MATCH';
        const path='Simulated request · '+destination+':'+port+' · ';
        if(matched){
          detail.textContent=path+'The request matched '+name+' and selected '+after.pool+
            '. After the modeled rollback, no listener matched, as before the change. Verify monitor health and recovery with real traffic.';
        }else{
          detail.textContent=path+(timing?'Service recovery is unconfirmed. Check the listener and pool.':
            'Access behavior is unresolved. Verify the published access policy, login, logging destination and session behavior.')+
            ' Deployment stays blocked.';
        }
      }catch{
        detail.textContent='Unable to confirm this request. Verify the current proposal again.';
      }finally{button.disabled=false}
    };
    return ()=>{button.remove();detail.remove()};
  }
  function showAlternative(correction,{label='Compare a lab alternative',timing=false,logging=false}={}){
    let removeRequest;
    const box=document.createElement('details'),summary=document.createElement('summary');
    const code=document.createElement('pre'),action=document.createElement('button'),result=document.createElement('p');
    summary.textContent=label;
    code.textContent=correction.text;
    action.type='button';action.textContent='Check alternative offline';
    result.textContent='This example can change the intended behavior. Your proposal stays in the editor.';
    box.append(summary,code,action,result);
    $('vItems').lastElementChild.append(box);
    const token=generation,baseline=base,profile=labProfile,draft=captureInputs();
    const current=()=>token===generation&&box.isConnected&&dialog.open&&
      merging()&&$('vPendingMerge').hidden&&sameInputs(draft);
    action.onclick=async()=>{
      removeRequest?.();
      if(busy||reading||!profile||!current()){
        result.textContent='The review changed. Verify the current proposal before comparing alternatives.';
        return;
      }
      action.disabled=true;
      result.textContent='Checking the alternative locally…';
      try{
        const tx=await inspect(1,baseline,correction.text,'17.5.1.6');
        const {recordedMerge}=await import('./merge-generator.mjs');
        const lab=await recordedMerge(baseline,correction.text,profile,'17.5.1.6',tx);
        if(!lab?.match||lab.comparison.decision!=='ACCEPTED'||lab.record.proposalSha256!==correction.sha256||
          lab.comparison.strict!==correction.strict)throw Error();
        const restored=await boundMergeRecovery(tx,baseline,correction.text);
        if(!current())throw Error();
        const holds=tx.change_report?.factors?.filter(f=>f.points>=80).map(f=>f.reason).join(' ');
        const provisioning=asmProvisioning(tx,lab,profile);
        result.textContent='Alternative only · '+lab.message+' '+
          (restored?'The inverse restored the modeled baseline.':'Rollback still needs verification.')+
          (restored&&tx.change_report?.decision==='BLOCK'?' Deployment remains blocked. '+(holds||'Check service behavior before rollout.'):'')+
          (provisioning?' '+provisioning:'')+
          ' The original proposal is unchanged.';
        if(timing||logging)removeRequest=offerCorrectionRequest(box,current,baseline,correction,tx,timing);
        // The alternative can restore the configuration and still leave
        // the service untested. Use only the result of this second check.
        if(timing&&restored&&lab.comparison.reviewRequired&&tx.change_report.decision==='REVIEW'){
          const {factors,impact}=tx.change_report;
          const risk=factors.find(f=>f.code==='UNTESTED');
          if(risk){
            const heading=document.createElement('strong');
            heading.textContent='Service risk · REVIEW · '+risk.code;
            const listener=impact?.untested_virtuals===1&&impact.virtuals?.length===1?impact.virtuals[0]:'';
            result.append(document.createElement('br'),heading,document.createElement('br'),
              (listener?listener+' · ':'')+risk.reason+' No probe ran. Verify failure detection and recovery on a matching sandbox.');
          }
        }
      }catch{
        result.textContent='Unable to confirm this example. Keep the original proposal blocked.';
      }finally{action.disabled=false}
    };
  }
  function offerComponent(component,review,draft){
    const token=generation;
    const local=!draft.profile,triple=component.triple===true;
    if(local)item('SSLO is already nominal in this file',
      'The original merge stays blocked. If you intend to leave SSLO unchanged, review the remaining edits in their original order. This check uses your file only. It cannot verify provisioning rollback or authorize deployment.');
    else item('Check a smaller change',triple?
      'Both lab VEs accepted the other two components together in a separate validation. Use that example only if SSLO provisioning is outside your change. The original stays blocked.'+
      (component.reordered?' The recorded pair lists LTM before ASM. Review the order below.':''):
      'If you only need the other component, you can omit the SSLO provisioning request from this lab draft. The original pair stays blocked.');
    const box=$('vItems').lastElementChild,details=document.createElement('details');
    const summary=document.createElement('summary'),code=document.createElement('pre'),button=document.createElement('button');
    summary.textContent=local?'Preview remaining changes':'Preview the draft without SSLO provisioning';
    code.textContent=component.text;details.append(summary,code);
    button.type='button';button.id=local?'vCheckRemaining':'vCheckComponent';
    button.textContent=local?'Check remaining changes offline':triple?'Check the two components only':'Check component only';
    box.append(details);
    (local?details:box).append(button);
    const current=()=>!busy&&!reading&&token===generation&&report===review&&dialog.open&&
      box.isConnected&&merging()&&$('vPendingMerge').hidden&&sameInputs(draft)&&
      (!local||details.open&&code.textContent===component.text);
    button.onclick=async()=>{
      const prompt=local?'Replace the draft with the remaining changes and verify them against the same file? SSLO stays nominal in the model. The original remains blocked. No device will change.':
        'Replace this lab draft and rerun offline checks without SSLO provisioning? The original stays blocked. No device will change.';
      if(!current()||!confirm(prompt)||!current())return;
      $('vMerge').value=component.text;
      $('vMergeFile').value='';
      await run(local?{remaining:component.proposalSha256,baseline:review.tx.change_report.sha256.baseline}:triple?'smallerPair':true);
    };
  }
  // A request diagnostic may change its own status to REVIEW. Never reuse
  // that report for the merge verdict, download controls or recorded results.
  function offerFlow(review,draft){
    const panel=document.createElement('details'),title=document.createElement('summary');
    panel.id='vFlow';title.textContent='Trace a request offline';
    panel.append(title);$('vItems').append(panel);
    const token=generation;
    const current=()=>token===generation&&report===review&&panel.isConnected&&dialog.open&&
      merging()&&$('vPendingMerge').hidden&&sameInputs(draft);
    let mounted=false;
    panel.ontoggle=async()=>{
      if(!panel.open||mounted||!current())return;
      mounted=true;
      try{
        const {mountFlow}=await import('./rc91-flow.mjs');
        if(!current()){mounted=false;return}
        panel.replaceChildren(title);
        // Never describe a model prediction as an exact lab result. The
        // correction preview does not replace the reviewed merge or its risk.
        const record=review.recordedMerge?.match===true?review.recordedMerge.record:null;
        const recordedRejection=record?.exact===true&&record.modules===draft.profile&&
          ['MCPD_REJECTED','INPUT_REJECTED','SYNTAX_REJECTED'].includes(record.native);
        const rejectionRisk=review.preflight?.prediction==='REJECTION_RISK';
        await mountFlow(panel,{draft,original:review.tx,current,recordedRejection,rejectionRisk,
          inspectFlow:flow=>inspect(1,draft.baseline,draft.proposal,draft.profile?'17.5.1.6':'',flow)});
      }catch{
        mounted=false;
        const warning=document.createElement('p');
        warning.textContent='Request tracing is unavailable. Your configuration review is unchanged.';
        panel.replaceChildren(title,warning);
      }
    };
    return ()=>{
      if(busy||reading||!current())return;
      panel.open=true;
      title.focus();
      title.scrollIntoView({block:'center'});
    };
  }
  function profileComparison(report){
    const panel=document.createElement('details'),title=document.createElement('summary');
    panel.id='vProfileComparison';
    title.textContent='Same change on other VE profiles ('+report.comparisons.length+')';
    panel.append(title);
    const names=modules=>modules.toUpperCase().split(',').join(' + ');
    const note=text=>{
      const p=document.createElement('p');
      p.textContent=text;
      panel.append(p);
    };
    note('Your '+names(report.modules)+' change stays blocked. Recorded validation accepted the same declaration on each listed profile. Studio tested rollback locally on a separate modeled baseline for each profile.');
    for(const record of report.comparisons){
      const h=document.createElement('strong');
      h.textContent=names(record.modules);
      panel.append(h);
      if(record.omitted.length)note('The local baseline excludes '+names(record.omitted.join(','))+'. No restoration result covers the omitted provisioning.');
      note('The complete inverse restored the model. An incorrect inverse was blocked.');
      if(record.risk)note('Deployment blocked · '+record.risk+' · '+record.reason);
      else note('Review service behavior and dependencies on the intended device before relying on this result.');
    }
    note('No live rollback was performed. Do not change provisioning to reproduce a lab example.');
    return panel;
  }
  function syntheticInventory({modules,base,serviceCode,serviceReason,secondaryCode,secondaryReason,setting,omissions}){
    const panel=document.createElement('details'),title=document.createElement('summary');
    panel.id='vSyntheticInventory';
    title.textContent='Synthetic inventory · Deployment blocked';
    panel.append(title);
    const line=(tag,value)=>{
      const node=document.createElement(tag);
      node.textContent=value;
      panel.append(node);
    };
    line('strong',modules.toUpperCase().split(',').join(' + '));
    line('p',serviceCode+' · '+serviceReason);
    if(secondaryCode)line('p',secondaryCode+' · '+secondaryReason);
    if(setting){
      line('p','Compare the setting · '+setting.advice);
      line('p',(setting.sameService?'The example keeps the service names and endpoints.':
        'The example uses different names, addresses and ports. Apply only the setting guidance.')+
        ' Both VEs accepted the separate example. The model still blocks it because the access policy is empty.');
    }
    if(serviceCode==='ACCESS_PROFILE_REVIEW'&&secondaryCode==='ACCESS_DEPENDENCIES')
      line('p','Both lab VEs accepted the declaration for validation on their original profiles. The additional modules belong to this offline model only. Test the intended access decisions and each linked service on a matching sandbox. Confirm WAF enforcement separately if required.');
    else if(serviceCode==='AFM_ATTACHMENT_REVIEW'&&secondaryCode==='DNS_FIREWALL_SITE')
      line('p','Both lab VEs accepted the declaration for validation on their original profiles. Only the offline model combined the firewall, DNS and web security modules. Test both DNS transports and verify firewall behavior, site failover and WAF enforcement on a matching sandbox.');
    else if(serviceCode==='APM_PAIR'||secondaryCode)
      line('p','Both lab VEs accepted this declaration during validation with their original profiles. Only the separate model included both APM and ASM. Check the intended access paths and WAF protection on a matching sandbox.');
    line('p','Studio blocked a rollback that targeted the wrong object.'+
      (omissions?' It also blocked all '+omissions+' attempts with a missing step.':'')+
      ' Your selected baseline and proposal are unchanged.');
    line('p','This inventory is for offline comparison only. No device was provisioned, no traffic was tested and no live rollback was performed.');
    line('pre',base);
    return panel;
  }
  function offerRehearsal(){
    const box=document.createElement('div'),button=document.createElement('button'),message=document.createElement('p');
    button.type='button';button.textContent='Rehearse rollback offline';
    box.append(button,message);$('vItems').append(box);
    const token=generation,change=$('vMerge').value,profile=labProfile,baseline=base;
    const current=()=>token===generation&&merging()&&labProfile===profile&&
      base===baseline&&$('vMerge').value===change&&box.isConnected;
    button.onclick=async()=>{
      if(busy||reading||!current())return;
      button.disabled=true;
      message.textContent='Testing the example and an incomplete inverse locally…';
      try{
        const {acceptedReview,compareRecordedProfiles}=await import('./rc88-accepted-review.mjs');
        const request={base:baseline,modules:profile,change,keepSettingProfile:true,version:'17.5.1.6',build:'0.0.25'};
        const verify=data=>{
          if(!current())throw Error();
          return inspect(data.mode,data.base,data.change,data.target);
        };
        const proof=await acceptedReview(request,verify);
        if(!current())return;
        if(!proof)throw Error();
        const other=proof.structuralMatch&&await compareRecordedProfiles(request,verify);
        if(!current())return;
        message.textContent=proof.message;
        if(other)box.append(profileComparison(other));
        if(proof.repair){
          const {text,changes,inventory,proposalSha256}=proof.repair;
          if(!text||text===change||!changes?.length||!proposalSha256||proposalSha256!==inventory?.proposalSha256||
             !inventory.modeledRestoration||!inventory.negativeControlRejected||!inventory.blocked||
             inventory.eligible!==false||inventory.deploymentEnabled!==false||inventory.nativeVerified!==false||
             inventory.serviceCode!=='AFM_ATTACHMENT_REVIEW'||inventory.secondaryCode!=='DNS_FIREWALL_SITE')
            throw Error('Unverified example');
          const panel=document.createElement('details');
          panel.id='vBindingRepair';
          const line=(tag,value)=>{
            const node=document.createElement(tag);
            node.textContent=value;panel.append(node);
          };
          line('summary','Compare repaired firewall references');
          line('p','Your draft is unchanged and remains blocked. Confirm the intended policy on each listener before changing its reference.');
          for(const {listener,from,to} of changes)line('strong',listener+' · '+from+' → '+to);
          line('p','Both lab VEs accepted this separate example for validation only. The inverse restored a separate synthetic inventory ('+
            inventory.modules.toUpperCase().split(',').join(' + ')+'). Deployment remains blocked. No live rollback or traffic was tested.');
          line('p',inventory.serviceCode+' · '+inventory.serviceReason);
          line('p',inventory.secondaryCode+' · '+inventory.secondaryReason);
          line('strong','Separate proposal');
          line('pre',text);
          box.append(panel);
        }else if(proof.inventory){
          box.append(syntheticInventory(proof.inventory));
        }else if(proof.alternative){
          const alt=proof.alternative;
          const details=document.createElement('details'),summary=document.createElement('summary');
          summary.textContent='Separate lab example · '+alt.modules.toUpperCase().split(',').join(' + ');
          details.append(summary);
          for(const [heading,content] of [['Synthetic baseline',alt.base],['Example proposal',alt.change],
            ['Example inverse only',alt.undo]]){
            const label=document.createElement('strong'),code=document.createElement('pre');
            label.textContent=heading;code.textContent=content;details.append(label,code);
          }
          box.append(details);
        }
      }catch{
        if(current()){
          message.textContent='Rehearsal incomplete. Keep the original change blocked.';
          button.disabled=false;
        }
      }
    };
  }
  function firewallCommands(batch){
    return /(?:^|\n)[ \t]*(?:create|modify|delete)\s+\/?security\s+firewall\b|(?:^|\s)fw-(?:enforced|staged)-policy(?:\s|$)/i.test(batch);
  }
  async function availabilityExample(proposal){
    if(!proposal.startsWith('create net vlan ')||!proposal.includes(' priority-group 10 session user-enabled state user-up '))return null;
    return (await import('./rc91-availability-builder.mjs')).availabilityBatch(proposal);
  }
  async function labCommands(text,emptyLab=false){
    if(text.includes('ltm persistence cookie ')||text.includes('persist replace-all-with { /Common/cookie ')){
      const cookie=await pairedCookie(text);
      if(cookie)return cookie;
    }
    if(emptyLab&&(text.includes('/Common/qa_origin ')||text.includes('/Common/qa_assets '))){
      const edit=await pairedEdit(text);
      if(edit?.edit)return edit;
    }
    if(firewallCommands(text)){
      const {pairedAcl}=await import('./rc91-acl.mjs');
      const acl=await pairedAcl(text);
      if(acl?.acl)return acl;
    }
    const known=pairedLtm(text);
    if(known)return known;
    const protocol=await pairedProtocol(text);
    if(protocol&&protocol.bucket!=='?')return protocol;
    const order=await pairedOrder(text);
    if(order&&order.bucket!=='?')return order;
    const evidence=await pairedTransient(text);
    if(!evidence||evidence.bucket==='?')return null;
    if(!evidence.id.endsWith('-missing'))return evidence;
    const name=evidence.id.replace(/-(change|cleanup)-missing$/,'');
    const row=[...routeRows,...profileRows,...editorRows].find(r=>r.kind==='change'&&r.id===name);
    const alternative=row?.commands.join('\n');
    const corrected=alternative&&await pairedTransient(alternative);
    return {...evidence,cleanup:evidence.id.endsWith('-cleanup-missing'),
      alternative:corrected?.bucket==='A'&&corrected.id===name+'-change-original'?alternative:null};
  }
  function showFirewallTrials(record,reference){
    const reasons={
      SYNTAX_ADDRESS:'an address-list syntax error',SYNTAX_RULE:'a rule-list syntax error',
      SYNTAX_POLICY:'a policy syntax error',SYNTAX_FIREWALL:'a firewall syntax error',SYNTAX:'a syntax error',
      WARNING:'a warning',UNAVAILABLE:'a licensing or provisioning requirement',
      AMBIGUOUS:'an ambiguous command',ERROR:'an error',UNKNOWN:'an inconclusive response'
    };
    item('Recorded TMSH transactions','Validation only on TMOS '+record.version+' build '+record.build+
      '. No change was committed.'+(reference?' The lab result does not validate this baseline.':''));
    for(const {profile,bucket,position,reason,syntaxRefused,code} of record.observations){
      const name=profile.toUpperCase().split(',').join(' + ');
      const where=position===0?'during submission':position?'while staging command '+position:'during validation';
      const detail=reasons[reason]??'an inconclusive response';
      const message=bucket==='A'?'Accepted this batch for validation only.':
        bucket==='R'?'MCPD rejected this batch with '+code+'.':
        syntaxRefused?'TMSH refused command '+position+' before MCPD validation. The response indicated '+detail+'.':
        'TMSH reported '+detail+' '+where+'. No confirmed MCPD decision.';
      item(name,message);
    }
    if(record.bucket==='?')item('No paired MCPD verdict',
      'Check each affected command and target provisioning before retrying the complete batch. Later commands may never have been staged.');
    item('AFM transaction scope','This comparison covers TMSH only. A configuration merge uses different syntax and requires its own check. Neither lab profile lists AFM. Verify provisioning and traffic separately.');
    const guidance={
      CANONICAL:'Creation and cleanup were staged together. A combined transaction cannot establish a separate rollback.',
      PREMATURE:'The batch attempts to remove an object before its users. For recovery, remove dependents first and test the inverse separately.',
      RESIDUAL:'The cleanup leaves the address list behind. Include its deletion after the rule list to restore the original object inventory.',
      FORWARD:'This batch tests the forward commands. Check the inverse against the original configuration before deployment.'
    };
    item('Recovery scope',((record.bucket==='A'&&guidance[record.sequence])||
      'The proposed batch must pass validation before it can establish a recovery plan.')+' No live rollback was verified.');
  }
  function showTransactionForecast(record,forecast,reference=false){
    const priority=record?.edit&&/^(four|six)-(http|tls)-/.test(record.id);
    const administrative=record?.edit&&/^(four|six)-(member-|node-|missing-node|wrong-port)/.test(record.id);
    if(record?.acl)showFirewallTrials(record,reference);
    else if(record?.faststack&&record.bucket==='?')
      item('No paired MCPD verdict','The transaction has no confirmed decision on both lab VEs. Check the commands and target provisioning before retrying.');
    else if(record?.edit&&record.commandRefused)
      item(record.syntaxRefused?'TMSH syntax rejected':'TMSH command refused',
        'Both VEs refused command '+record.position+' before submission to MCPD. '+
        (/^(?:assets-(?:address|port)-|https?-(?:invalid|repair|repeated)-)/.test(record.id)?
          'Specify each translation setting once. Use lowercase enabled or disabled and confirm which behavior you need.':
          priority?'Choose a nonnegative '+(record.id.endsWith('-negative-min')?'minimum active member count.':'member priority group.'):
          administrative?'Check the exact node or member path. Use user-enabled or user-disabled for session, and user-up or user-down for state.':
          'Check the pool setting and its allowed values.')+(record.alternative?' Compare the accepted example below.':''));
    else if(record?.edit&&record.syntaxRefused)
      item('TMSH syntax rejected','Both VEs refused command '+record.position+' before submission to MCPD. Check the minimum and use min N of { /Common/http /Common/tcp }.');
    else if(record?.edit&&!['A','R'].includes(record.bucket))
      item('No paired MCPD verdict','The whole service batch has no conclusive result on both VEs. Keep it unverified.');
    else if(record){
      const rejected=record.bucket==='R'||record.code;
      item('Recorded MCPD result', 'Both lab VEs '+(rejected?'rejected these commands'+(record.code?' with '+record.code:''):'accepted these commands')+
        ' in validation-only transactions on TMOS 17.5.1.6 build 0.0.25 (ASM + LTM and APM + LTM). '+
        (reference?'The lab result does not validate this baseline. ':'')+'No change was committed.');
    }else item('MCPD result unknown','No exact paired result for these commands. Check the complete batch against a trusted VE.');
    if(record?.cookieTrial){
      const message=record.id==='rename-wrong'?
        'The last command sets offset 3. The profile started at 1. MCPD accepted this edit, but it would leave a different offset. Compare the original settings before using any inverse.':
        record.id.endsWith('-combined')?
        'The lab refused creation and cleanup in a single transaction. The alternative tests creation alone. Verify removal separately against the populated service.':
        record.id.endsWith('-mirror')&&record.bucket==='R'?
        'Mirroring was refused for insert. The alternative omits mirroring. Check the effect on high availability.':
        'These checks did not verify cookie exchange, traffic or committed recovery.';
      item('Cookie persistence',message);
    }
    if(record?.order){
      const left=record.id.endsWith('-leave-node')?'a node':record.id.endsWith('-leave-profile')?'a server SSL profile':record.id.endsWith('-leave-vlan')?'a VLAN':null;
      const advice=left?'This batch leaves '+left+' in the model. Both VEs accepted the net change. Include the missing delete to restore the original object list.':
        record.code==='01070623:3'?'Delete the virtual server before its VLAN. MCPD rejected the opposite order even in a single transaction.':
        record.code?'The remaining pool or virtual server references an object this batch removes. Delete dependents first.':
        record.id.endsWith('-first')?'Both VEs accepted this order in a single transaction. For a separate rollback, remove the virtual server before its profiles or pool, then remove the nodes.':
        record.id.endsWith('-canonical')?'Creation and cleanup were staged together. Check a separate rollback against the actual prior configuration.':
        'The service was staged for validation only. Verify the inverse and test traffic separately.';
      item('Recovery scope',advice);
    }
    if(record?.edit)
      item('Whole batch only','The recording covers a single transaction including setup. It cannot verify edits against existing objects, a separate rollback or live traffic.');
    if(record?.edit&&record.bucket==='A'&&/-(wrong|partial)$/.test(record.id))
      item('Incorrect undo','MCPD accepted the final configuration, but the undo leaves the service changed. Select Edits only to check restoration against the synthetic starting service.');
    if(record?.edit&&record.bucket==='A'&&record.id.endsWith('-implicit-reverse'))
      item('Original settings omitted','The final command enables both settings explicitly. Check the supplied undo against the starting service in Edits only.');
    if(record?.edit&&record.bucket==='A'&&record.id.endsWith('-restored-pool'))
      item('Pool restored, translation disabled','The pool was absent at an intermediate step. Check that edit separately. Returning to the original pool leaves both translation settings changed.');
    if((priority||administrative)&&record.bucket==='R'&&record.id.endsWith('-wrong-port'))
      item('Pool member port','The edit targets member '+(priority?'B':'A')+' on port 8444. This pool defines it on port 8443.');
    if(administrative&&record.bucket==='R'&&record.id.endsWith('-missing-node'))
      item('Missing node','Check the missing node name and partition first. The example disables sessions on node A, a different target. Confirm that target before using the example.');
    if(administrative&&record.commandRefused&&/-(runtime|monitor)$/.test(record.id))
      item('Runtime value','The comparison keeps the starting service unchanged and omits the refused edit. Choose explicit administrative settings for a configuration change.');
    if(priority&&record.bucket==='R'&&record.id.endsWith('-missing-monitor'))
      item('Missing monitor','The service does not define /Common/qa_missing. The setup example retains the original HTTP monitor and omits the failed edit. Define the monitor first if you intend to replace it.');
    if(priority&&record.commandRefused&&record.id.endsWith('-negative-min'))
      item('Minimum active members','The comparison changes the minimum from one to two. Both priority groups can become active. Check the intended failover behavior.');
    const corrected=record?.edit&&(record.id.endsWith('-restored')||priority&&record.id.endsWith('-fixed-monitor'));
    if(corrected&&record.bucket==='A')
      item('Invalid intermediate change','Both VEs rejected the same setup and edit without the later correction. Acceptance covers the corrected transaction only. Do not apply the intermediate change separately or rely on the correction as a rollback.');
    if(!corrected&&((record?.cleanup&&!record.edit)||forecast==='CLEANUP_ONLY'))
      item('Cleanup can hide an invalid change','This batch removes the affected objects. Test the forward change without cleanup. Resolve missing references or conflicting profiles before checking rollback.');
    item('Offline prediction',forecast==='WARNING_RISK'?
      'Possible monitor timing warning. Acceptance is unconfirmed. Use a timeout longer than the check interval, including inherited settings. Validate the forward service and check removal in a separate transaction.':
      forecast==='RESTORED_ONLY'?
      'A later command corrects an unsafe intermediate change. Only the combined batch may validate. Check the original edit and rollback separately.':
      forecast==='CLEANUP_ONLY'?
      (corrected?'The later correction may let the batch validate. Check the earlier edit separately.':
      'The full transaction may validate with no net change. The forward commands alone may fail validation.'):
      forecast==='ACCEPTANCE_POSSIBLE'?
      'The model predicts possible acceptance. Review traffic and recovery findings separately.':
      forecast==='REJECTION_RISK'?'The model predicts a rejection.':'The model cannot predict MCPD acceptance for this input.');
    if(record?.alternative&&!reference){
      if(record.id==='udp-http')item('Transport change','The tested HTTP alternative switches the service from UDP to TCP. Confirm this matches the intended traffic.');
      const button=document.createElement('button');
      button.type='button';button.textContent=record.order||(record.acl&&record.transient)?'Review combined cleanup example':'Review tested alternative';
      const proposal=commands.value,token=generation;
      button.onclick=async()=>{
        if(token!==generation||base||busy||commands.value!==proposal)return;
        const replace=administrative&&record.id.endsWith('-missing-node')?
          'Replace this draft with an example that disables sessions on node A instead of the missing node, then verify it offline?':
          'Replace this draft with the tested alternative and verify it offline?';
        if(!confirm(replace))return;
        commands.value=record.alternative;invalidate();await run();
      };
      if(record.acl||record.edit){
        const details=document.createElement('details'),summary=document.createElement('summary'),preview=document.createElement('pre');
        summary.textContent='Alternative accepted by both VEs';
        preview.textContent=record.alternative;
        details.append(summary,preview);$('vItems').append(details);
      }else item('Alternative accepted by both VEs',record.alternative);
      $('vItems').append(button);
    }
  }
  async function profileCorrection(tx,original,proposal){
    if(!tx?.findings?.some(f=>f.level==='FAIL'&&['TLS_TRANSPORT_CONTEXT','SSL_CONTEXT'].includes(f.code)))return null;
    try{
      const {profileFix,offerProfileFix}=await import('./rc91-profile-fix.mjs');
      const fix=await profileFix(tx,original,proposal,inspectPrefix);
      if(!fix)return null;
      return (draft,token)=>offerProfileFix($('vItems'),fix,{
        current:()=>!busy&&!reading&&dialog.open&&token===generation&&sameInputs(draft)&&commands.value===proposal,
        apply:async text=>{commands.value=text;invalidate();await run()}
      });
    }catch{return null}
  }
  function render(r,draft,component=null,diagram=null,hold=null){
    const {tx,waf,recovery}=r,decision=tx?.change_report?.decision;
    const merge=tx?.mode==='merge';
    const supplied=r.suppliedEdit;
    const inverse=supplied?supplied.verified:merge?mergeRecovery(tx):generatedRecovery(tx);
    const restored=!waf||recovery?.status==='PASS';
    const rollback=(!tx||inverse)&&restored;
    const failed=x=>x&&['ERROR','FAIL'].includes(x.status);
    // A missing archive match holds the appliance forecast. A verified
    // local inverse can still support offline editing of the modeled draft.
    const modelOnly=merge&&r.recordedMerge?.comparison?.source==='MODEL_ONLY';
    const rejectedMerge=merge&&r.preflight?.prediction==='REJECTION_RISK';
    const aclHold=r.ltm?.record?.acl&&r.ltm.record.bucket!=='A';
    const stackHold=r.faststack&&(r.ltm?.record?.bucket!=='A'||r.ltm.record.trafficReview);
    const dependencyHold=r.traffic?.hold||r.availability?.hold||stackHold||aclHold||['CLEANUP_ONLY','RESTORED_ONLY','REJECTION_RISK'].includes(r.ltm?.forecast);
    const readback=wafReadbackHold(tx);
    if(readback)r.wafReadback=readback;
    else if(disabledWafDraft(tx,draft.proposal))
      r.wafModeCaution='This draft requests blocking-mode disabled. Merge acceptance alone cannot confirm the applied setting. Check TMSH and enforcementMode in the exported policy on a matching sandbox. '+detachedWaf;
    const blocked=readback?.blocked||dependencyHold||rejectedMerge||(!modelOnly&&r.recordedMerge?.blocked)||failed(tx)||failed(waf)||!rollback||decision==='BLOCK';
    const constraint=separateRollback(tx,draft.proposal);
    if(constraint){r.combinedConstraint=constraint;item("Separate rollback required",constraint.message)}
    const uncertain=r.ltm&&(r.ltm.forecast!=='ACCEPTANCE_POSSIBLE'||r.ltm.record?.bucket==='?');
    const review=r.wafModeCaution||r.httpReplay||r.availability||uncertain||modelOnly||constraint||(tx&&(tx.status!=='PASS'||decision!=='READY_FOR_REVIEW'))||(waf&&waf.status!=='PASS');
    mark('vState',blocked?'Change blocked':review?'Review needed':'Offline checks passed',blocked?'bad':review?'review':'good');
    const status=(id,x)=>{if(x)mark(id,x.status,x.status==='PASS'?'good':failed(x)?'bad':'review')};
    status('vTx',tx);status('vWaf',waf);
    mark('vBack',rollback?(r.syntheticEdit||readback?'Model only':'Verified'):'Blocked',rollback?(r.syntheticEdit||readback?'review':'good'):'bad');
    if(r.syntheticEdit)item('Synthetic service',r.syntheticEdit);
    if(supplied)item('Supplied rollback',supplied.verified?'Verified against the synthetic configuration only.':
      'Blocked. The supplied rollback did not establish restoration of the starting configuration.');
    mark('vRisk',constraint?'Separate rollback':tx?(decision==='READY_FOR_REVIEW'?'No block':decision||'Unknown'):'Policy only',decision==='BLOCK'?'bad':decision==='REVIEW'?'review':'');
    if(r.httpReplay&&!blocked)mark('vRisk','Separate rollback','review');
    if(r.traffic)mark('vRisk',r.traffic.failed?'Recorded HTTP 503':blocked?'Comparison held':'Traffic review',blocked?'bad':'review');
    if(r.ltm)showTransactionForecast(r.ltm.record,r.ltm.forecast,!r.faststack);
    if(r.faststack){
      const result=r.ltm?.record;
      item('Transport validation scope','Only an exact forward TMSH batch can match the recorded validation. A configuration merge uses different syntax. No traffic, TLS handshake or live rollback was tested.');
      if(result?.trafficReview)item('Traffic review','The accepted commands still require a traffic test. Keep the service on hold until application behavior is confirmed.');
    }
    if(uncertain){
      mark('vTx','Unverified','review');
      mark('vRisk','Review required','review');
    }
    if(r.availability){
      mark('vRisk',r.availability.empty?'No candidates':blocked?'Check findings':'Health unknown',blocked?'bad':'review');
    }
    if(r.ltm?.forecast==='RESTORED_ONLY'){
      mark('vTx','Full batch only','review');
      mark('vRisk','Unsafe first edit','bad');
    }
    if(aclHold){
      mark('vTx',r.ltm.record.syntaxRefused?'TMSH syntax rejected':r.ltm.record.commandRefused?'TMSH command refused':'Check lab result','bad');
      mark('vRisk','Blocked','bad');
    }
    if(r.faststack){
      const record=r.ltm?.record;
      mark('vTx',record?.bucket==='A'?'Lab accepted':record?.bucket==='R'?'Rejected by MCPD':'Unverified',record?.bucket==='R'?'bad':'review');
      if(blocked)mark('vRisk',record?.trafficReview?'Traffic review':'Blocked','bad');
    }
    if(rejectedMerge){
      mark('vTx','Rejection risk','bad');
      mark('vRisk','Blocked','bad');
    }
    if(readback){
      mark('vRisk','WAF mode mismatch','bad');
      item('WAF blocking mode differs on readback',readback.message);
    }else if(r.wafModeCaution){
      if(!blocked&&!constraint)mark('vRisk','Check WAF mode','review');
      item('Confirm WAF blocking mode',r.wafModeCaution);
    }
    if(tx?.findings?.some(f=>['FILE_CONTENT','CHAIN_PAIR','SSL_FILE'].includes(f.code))&&
       tx.changes?.some(c=>c.object.startsWith('ltm profile client-ssl '))){
      item('Check the certificate and key','For a protected key, configure its passphrase on the matching certificate chain entry through the target’s secure credential workflow. Omitting it caused MCPD error 01070313:3 in the lab. Keep private keys and passphrases out of Studio and Git. Confirm the binding on the target and test a TLS handshake.');
    }
    if(!rejectedMerge&&r.mergeForecast)item(r.mergeForecast.title,r.mergeForecast.message);
    if(r.preflight){
      const {prediction,action}=r.preflight;
      const titles={REJECTION_RISK:'Possible rejection',WARNING_RISK:'Possible appliance warning',
        ACCEPTANCE_POSSIBLE:'Forward check only',UNKNOWN:'Incomplete coverage'};
      item('Rust model · '+titles[prediction],action.replace(/[.]?$/,'.')+
        ' This prediction cannot verify recovery or authorize deployment.');
    }
    const setting=merge?!draft.profile&&settingGuidance(tx):tx&&transactionSetting(draft.proposal,tx);
    if(setting)item(setting.title,setting.detail);
    if(setting?.observation)item('Recorded commands only',setting.observation);
    // An imported inventory can establish a structural inverse. Keep the
    // service checks visible without attaching an archived appliance result.
    const highlighted=new Set();
    if(merge&&!draft.profile&&!r.recordedMerge&&inverse&&decision==='BLOCK'&&r.mergeForecast?.source==='STRICT_MODEL'){
      const factor=code=>tx.change_report.factors.find(f=>f.code===code&&f.points===80);
      if(factor('ACCESS_PROFILE_REVIEW')&&factor('ACCESS_DEPENDENCIES'))
        for(const [title,advice] of accessGuidance(tx,r.mergeForecast))item(title,advice);
      const site=[factor('AFM_ATTACHMENT_REVIEW'),factor('DNS_FIREWALL_SITE')];
      if(site.every(Boolean)){
        item('Site removal modeled · Deployment blocked',
          'The inverse restored the imported baseline offline. On a matching sandbox, test the web listener and both DNS transports, then verify failover and recovery. No device or traffic was tested.');
        // Show the actual attachment and endpoint hazards before the object list.
        for(const f of site){item(f.code,f.reason);highlighted.add(f)}
      }
    }
    const openTrace=merge&&tx.change_report?.sha256&&(!diagram||diagram.local)?offerFlow(r,draft):null;
    if(r.recordedMerge)item(modelOnly?'Offline comparison':'Recorded appliance result',r.recordedMerge.message);
    if(merge){
      dnsAnswerRisk(r,draft.profile,highlighted);
      firewallVisibility(r,draft.profile,highlighted,openTrace);
    }
    if(r.recordedMerge){
      const history=inactiveWafHistory(tx,r.recordedMerge,draft);
      if(history)item('Inactive WAF policy · Rollback history',history);
      if(modelOnly)for(const [title,advice] of accessGuidance(tx,r.mergeForecast))item(title,advice);
      if(modelOnly)item('Appliance outcome unknown','Recorded acceptance is unavailable. The rollback check covers only the model. Verify the exact proposal and baseline on a trusted sandbox.');
      if(r.recordedMerge.nameComparison)
        item('Similar lab example','Both VEs accepted an example with a different object prefix. Your names may conflict with existing objects. This proposal remains unverified.');
      const review=r.recordedMerge.comparison?.review;
      const timing=r.recordedMerge.timingWarning===true&&r.recordedMerge.comparison?.reason==='RECORDED_WARNING'&&
        r.recordedMerge.comparison.decision==='WARNING';
      const logging=r.recordedMerge.comparison?.reason==='RECORDED_WARNING'&&
        r.recordedMerge.comparison.decision==='WARNING'&&tx.findings.some(f=>f.code==='ACCESS_LOG_DEFAULT');
      if(timing&&modeledMonitorRemoval(tx))
        item('Modeled removal only','Studio could remove the new objects in dependency order offline. The timing warning still blocks rollback. No live removal was tested. Verify creation and removal in separate transactions.');
      if(review){
        item(review.title,review.action);
        if(review.correction)showAlternative(review.correction,{timing,logging});
      }
      if(r.recordedMerge.comparisonGuidance)item('No validated replacement',r.recordedMerge.comparisonGuidance);
      if(r.recordedMerge.familyAlternatives){
        item('Two lab examples match this draft','Decide whether the client TLS profile belongs in the change. Each proposal below was accepted by both lab VEs for configuration validation only. Your draft stays blocked.');
        for(const alternative of r.recordedMerge.familyAlternatives){
          const remove=alternative.kind==='remove';
          item(remove?'Omit the extra profile':'Retain the TLS profile',alternative.advice);
          showAlternative(alternative,{label:remove?'Compare without the extra TLS profile':'Compare with the TLS profile retained'});
        }
      }
      if(r.recordedMerge.serviceAlternative){
        const alternative=r.recordedMerge.serviceAlternative;
        item(alternative.linked?'Separate lab comparison':alternative.family&&alternative.kind==='example'?'Different configuration example':
          alternative.family&&alternative.kind==='remove'?'Remove the extra declaration':
          alternative.logout?'Logout group comparison':alternative.clientSsl?'Client SSL inheritance comparison':
          alternative.trafficReview?'Traffic comparison':r.recordedMerge.timingWarning?'Monitor timing comparison':
          r.recordedMerge.record.native==='ACCEPTED'?'Capacity comparison':'Service correction',alternative.advice+' Both lab VEs accepted the alternative for configuration validation only.');
        showAlternative(alternative,{timing,logging});
      }
      const peers=r.recordedMerge.comparison?.otherFindings;
      if(peers)item('Similar lab findings',
        'The VE rejected '+peers.rejected+' of '+peers.total+' other declarations with the same offline findings and lab profile.'+
        (peers.observedCodes.length?' Recorded codes include '+peers.observedCodes.slice(0,4).join(', ')+'.':'')+
        ' These are examples only. The VE did not check this input.');
      if(hold)$('vItems').append(hold);
      else if(r.recordedMerge.comparison?.reason==='STRICT_REVIEW')
        item('Rollback still required','The VE accepted the declaration. Studio cannot prove that the inverse restores the original state. Keep this change on hold.');
      const probes=sharedGuidance(tx,r.recordedMerge,draft.profile);
      if(probes.length){
        const panel=document.createElement('details');
        panel.id='vNamespaceComparison';
        const line=(tag,value)=>{
          const node=document.createElement(tag);node.textContent=value;panel.append(node);
        };
        line('summary','Compare TMSH visibility on both lab VEs');
        line('p','TMOS 17.5.1.6 build 0.0.25 · Studio indexed these object types but could not fully check their contents.');
        for(const {object,line:number,reads,control} of probes){
          line('strong',object+' · line '+number);
          line('p',reads);
          if(control)line('p',control);
        }
        line('p','These checks covered object types only. A successful list can be empty. The lab discarded all command trials. Confirm provisioning, read back the exact objects and test rollback on a matching sandbox. This change stays blocked.');
        const row=document.createElement('div');row.append(panel);$('vItems').append(row);
      }
      if((r.recordedMerge.comparison?.reason==='STRICT_REVIEW'||r.recordedMerge.trafficCorrection)&&r.recordedMerge.record?.recordedAt)
        offerRehearsal();
      if(component?.accepted&&component.controlRejected&&component.pair===r.recordedMerge.record?.proposalSha256)
        offerComponent(component,r,draft);
      if(r.recordedMerge.record?.codes.includes('01020056'))
        item('Missing pool','Include the referenced pool before the virtual server, or select one present in the original configuration.');
      if(!diagram&&!review&&r.recordedMerge.record?.codes.includes('01020036'))
        item('Missing dependency','Verify the parent profile exists in the selected partition. For the lab example, generate the LTM DNS profile with /Common/dns as its parent.');
    }
    if(component&&!draft.profile&&!r.recordedMerge)offerComponent(component,r,draft);
    const provisioning=asmProvisioning(tx,r.recordedMerge,draft.profile);
    if(provisioning)item('Check ASM provisioning',provisioning);
    if(diagram)$('vItems').append(diagram.panel);
    if(tx){
      item('Dry run scope',(merge?'Configuration merge':'TMSH transaction')+' · '+(tx.target_version||tx.version||'Version unknown')+' · '+(snapshot?'Inspected VE baseline':'Local baseline')+'. This check makes no changes.');
      if(livePlans?.()&&!merge&&!waf&&!blocked&&!constraint&&generatedRecovery(tx)){
        const token=generation,proposal=commands.value;
        planActions($('vItems'),api,proposal.trim(),()=>dialog.open&&token===generation&&commands.value===proposal&&sameInputs(draft)&&livePlans());
      }
      if(!livePlans?.()&&document.documentElement?.dataset?.edition!=='offline'&&!merge&&!waf&&!blocked&&!constraint&&generatedRecovery(tx))
        item('Check on an enrolled BIG-IP','Sign in on the live Studio operator to check this transaction against the actual running configuration. A fresh review and verified inverse are required before deployment.');
      const priority='modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }';
      if(!livePlans?.()&&document.documentElement?.dataset?.edition!=='offline'&&!merge&&!waf&&!blocked&&!uncertain&&
          tx.status==='PASS'&&tx.rollback_gate?.verified&&commands.value.trim()===priority&&
          tx.generated_rollback?.script?.trim()===priority.replace('group 15','group 5'))
        item('Review on the operator controller','This edit moves traffic to B. Run node scripts/studio-live.mjs review on the enrolled controller. Studio checks the actual running state, service and inverse before allowing deployment. This file cannot authorize a change.');
      if(!merge&&localTarget())item('Selected TMOS version','You selected 17.5.1.6 for this local file. Studio has not checked the target device.');
      if(!merge&&!tx.target_version&&tx.generated_rollback?.script?.includes('members replace-all-with'))
        item('Rollback affects the full pool','Check every member before using this rollback. If your target is TMOS 17.5.1.6, select that version under Configuration and verify again.');
      if(merge&&(tx.changes||[]).some(c=>c.object?.startsWith('apm ')))
        item('Access verification scope','Configuration checks do not exercise authentication, session behavior or policy publication. Confirm access and denial paths on a provisioned sandbox.');
      item('Modeled object count',tx.baseline_objects+' before, '+(tx.result_objects??'unknown')+' after.');
      if(!merge)item('Configuration',(tx.staged_count??0)+' staged commands · '+(tx.baseline_objects??0)+' baseline objects');
      for(const c of (tx.changes||[]).slice(0,30))item(c.object,c.action+' · '+(c.fields||[]).join(', '));
      for(const c of (tx.changes||[]).slice(0,30)){
        for(const [key,diff] of Object.entries(c.routing||{})){
          if(!['pool','monitor','connection-limit','destination','address','network','gw','mtu','tag'].includes(key))continue;
          item(c.object+' · '+key,String(diff?.before??'unset')+' → '+String(diff?.after??'unset'));
        }
      }
      for(const f of tx.change_report?.factors||[])if(!highlighted.has(f))item(f.code,f.reason);
      text('vReverse',supplied?(inverse?'The supplied rollback restored the modeled configuration.':'Supplied rollback blocked. Review the original values and dependency order.'):
        inverse?'The generated reverse batch restored the modeled configuration.':setting?.rollback||'No verified reverse batch. Check the baseline and explicit original values.');
      if(r.syntheticEdit)text('vReverse',$('vReverse').textContent+' '+r.syntheticEdit);
      if(inverse)text('vScript',supplied?editSession.undo:tx.generated_rollback.script);
      $('vSaveUndo').disabled=!!supplied||!inverse||blocked;
    }else text('vReverse','No TMSH batch in this review.');
    if(waf){
      item('WAF dry run','Selected JSON checks and draft recovery only. No policy attachment was tested. A TMSH comparison does not validate this policy.');
      policyDiff(waf);
      item('WAF policy',state().doc.policy.name+' · '+(waf.enforcement||'unspecified enforcement'));
      text('vCheckpoint',restored?'Original JSON passed the reverse policy check. Save it before changing an existing policy. This covers draft recovery only.':'The original policy requires review. Recovery is unverified.');
      $('vSavePolicy').disabled=!restored;
    }else text('vCheckpoint','No policy in this review.');
    const policyFindings=waf?policyReviewFindings(waf,recovery,state().original.policy,state().doc.policy):[];
    for(const f of [...(tx?.findings||[]),...policyFindings].slice(0,60)){
      const settingRollback=setting?.rollback&&f.source==='rollback'&&f.code==='ROLLBACK_REQUIRED';
      item(f.code+(f.scopeLabel?' · '+f.scopeLabel:'')+(f.line?' · line '+f.line:''),settingRollback?'The original setting could not be restored in the model.':[f.message,f.remediation].filter(Boolean).join(' '));
    }
    item('Required rollback',[$('vReverse').textContent,$('vCheckpoint').textContent].join(' '));
    r.sendable=!!(!r.httpReplay&&!r.availability&&!r.faststack&&!merge&&!uncertain&&!constraint&&snapshot&&tx&&!blocked&&tx.status==='PASS'&&['READY_FOR_REVIEW','REVIEW'].includes(decision)&&(!waf||waf.status==='PASS'));
    if(snapshot&&!r.sendable)text('vResult','The offline review must clear the TMSH, rollback and policy checks before a native comparison. Resolve any blocked risk findings.');
    if(r.sendable){
      text('vPayload',commands.value+'\n\nGenerated inverse for the second check\n'+tx.generated_rollback.script);$('vSendBox').hidden=false;
      item('Optional trusted VE','Review this transaction under Trusted VE. The VE validates the forward batch and a second batch including the generated inverse. Both are discarded.');
    }
    if(merge&&labProfile&&!blocked&&tx.status==='PASS'&&restored&&(!waf||waf.status==='PASS')){
      $('vDownloadConf').hidden=$('vDownloadConf').disabled=false;
      item('Offline scope','The undo commands restored the modeled configuration. Check provisioning and object visibility on the target before use. Live recovery, traffic handling and policy enforcement remain unverified.');
      item('Proposal download','Save the modeled objects for offline editing. Check them against your actual baseline before use.');
    }
    // Keep the exact editor state out of the exported diagnostics. An edit
    // can occur without an input event or during asynchronous hash checks.
    exportInputs={...draft,undo:!supplied&&inverse&&!blocked,policyUndo:!!waf&&restored};
    $('vSave').disabled=false;
  }
  async function checkPolicy({doc,original,draftRaw,originalRaw}){
      let waf=null,recovery=null;
      if(doc){
        const a=policyText(original,originalRaw),b=policyText(doc,draftRaw);
        waf=await inspect(5,a,b);
        // Replace the full edited document in a detached workspace, preserving
        // original numeric lexemes and fields outside the builder schema.
        const copy=restoreDraft(originalRaw,draftRaw);
        if(copy.raw!==originalRaw)throw Error('Policy restore mismatch.');
        recovery=await inspect(5,b,policyText(copy));
        for(const result of [waf,recovery]){
          if(result.status==='PASS'&&(result.mode!=='waf'||result.compared!==true||result.native_verified!==false||
            result.finding_count!==0||!Array.isArray(result.findings)||result.findings.length))
            throw Error('Incomplete policy comparison. Repeat verification.');
        }
      }
      return {waf,recovery};
  }
  function emptyMergeEditor(){
    return !base&&!snapshot&&!labProfile&&!$('vFile').files.length&&!$('vMerge').value&&
      !$('vMergeFile').files.length&&$('vPendingMerge').hidden;
  }
  async function run(componentOnly=false,snatSample=null){
    if(merging()){
      if(!$('vPendingMerge').hidden){
        pane('vConfig');mark('vState','Input needed','bad');
        $('vKeepMerge').focus();return;
      }
      invalidate();
      const token=generation,baseline=base,proposal=$('vMerge').value,draft=captureInputs();
      // A generator sample is scoped to this single review. It never enters
      // the verifier or evidence lookup and is discarded on editor changes.
      if(snatSample)draft.snatSample=snatSample;
      if(!baseline||!proposal.trim()||partialLtm){
        pane('vConfig');mark('vState','Input needed','bad');
        text('vInputError',partialLtm?'Choose the original bigip.conf for a merge. The inspected LTM export is partial.':!baseline?'Choose the original bigip.conf above.':'Enter the proposed configuration.');
        (!baseline||partialLtm?$('vFile'):$('vMerge')).focus();return;
      }
      lock(true);mark('vState','Checking locally…');
      try{
        if(draft.doc&&!draft.doc.policy)throw Error('Open a JSON WAF policy or clear the XML draft.');
        if(new Blob([proposal]).size>33554432)throw Error('Keep the proposed configuration under 32 MiB.');
        const tx=await inspect(1,baseline,proposal,labProfile?'17.5.1.6':'');
        if(componentOnly?.remaining&&(labProfile||tx.change_report?.sha256?.proposal!==componentOnly.remaining||
          tx.change_report.sha256.baseline!==componentOnly.baseline))
          throw Error('The remaining edits could not be matched to the preview. Review the draft and verify it again.');
        const {nativePrediction}=await import('./rc88-native.mjs');
        const prediction=await nativePrediction(tx,baseline,proposal);
        const {mergeForecast}=await import('./rc91-merge-forecast.mjs');
        const context=await mergeForecast(tx,baseline,proposal,labProfile);
        if(['REVIEW','PASS'].includes(tx.status)&&tx.target_version==='17.5.1.6'&&!prediction)
          throw Error('Rust prediction unavailable or inconsistent. Keep the change blocked and repeat the check.');
        let evidence=null,component=null,diagram=null,hold=null;
        if(labProfile){
          const {recordedMerge}=await import('./merge-generator.mjs');
          evidence=await recordedMerge(baseline,proposal,labProfile,'17.5.1.6',tx);
          try{hold=await holdPanel(tx,evidence,draft)}
          catch{/* Missing peer evidence leaves the selected profile's review intact. */}
          diagram=await reviewComparisons(baseline,proposal,labProfile,tx,evidence);
          if(evidence?.match&&evidence.blocked&&evidence.comparison.reason==='STRICT_REVIEW'&&
             tx.findings.some(f=>f.code==='SSL_PAIR')&&tx.findings.some(f=>f.code==='UNRESOLVED')){
            try{
              const {clientSslComparison}=await import('./rc91-service-comparison.mjs');
              const alternative=await clientSslComparison(baseline,proposal,labProfile);
              if(alternative)evidence.serviceAlternative=alternative;
            }catch{/* Optional lab comparisons cannot change the original decision. */}
          }
          if(evidence?.match&&evidence.blocked&&evidence.comparison.reason==='STRICT_REVIEW'&&
             tx.findings.some(f=>f.code==='FIRST_USE_RESIDUE')){
            try{
              const {componentFor}=await import('./rc91-component.mjs');
              component=await componentFor(proposal);
            }catch{/* The optional example cannot affect the original verdict. */}
          }
          if(evidence?.comparison?.reason==='NO_MATCH'&&(['ACCEPTANCE_POSSIBLE','UNKNOWN'].includes(prediction?.prediction)||
             (tx.status==='PASS'&&tx.change_report?.decision==='BLOCK'&&tx.change_report.factors.some(f=>f.code==='POOL_PRIORITY_CAPACITY')))){
            const {compareNames}=await import('./rc88-name-comparison.mjs');
            evidence.nameComparison=await compareNames(baseline,proposal,labProfile,tx)||await capacityExample(baseline,proposal,labProfile,tx);
          }
        }else if(tx.sslo_omission&&tx.status==='REVIEW'&&tx.change_report?.decision==='BLOCK'){
          try{
            const {nominalOmission}=await import('./rc91-component.mjs');
            const remaining=await nominalOmission(baseline,proposal,tx);
            if(remaining?.text&&/^[0-9a-f]{64}$/.test(remaining.proposalSha256))component=remaining;
          }catch{/* A missing preview leaves the original hold in place. */}
        }
        if(tx.mode!=='merge'&&tx.status!=='FAIL')throw Error('The merge could not be parsed. Review the configuration format.');
        if(mergeRecovery(tx)&&!await boundMergeRecovery(tx,baseline,proposal))throw Error('The merge rollback is not bound to these inputs. Verify using localhost or HTTPS.');
        const {waf,recovery}=await checkPolicy(draft);
        if(token!==generation)return;
        if(!sameInputs(draft))throw Error('The inputs changed. Rerun verification.');
        report={tx,waf,recovery,device:null,sendable:false,preflight:prediction?.prediction==='MODELED_PASS'?null:prediction,recordedMerge:evidence,mergeForecast:context};
        // The strict forward advisory is bound to the same input hashes. Keep
        // its network caveat separate from both the verdict and the report.
        if(prediction?.prediction==='MODELED_PASS'&&prediction.scope==='GATEWAY_SERVICE')
          item('Routing checks before deployment',prediction.action);
        if(componentOnly==='smallerPair')item('Two components only','These results cover the separate pair on the same modeled baseline. SSLO provisioning was omitted. The original three-component change stays blocked.');
        if(componentOnly?.remaining)item('Remaining changes only','This fresh offline check uses the same imported file with SSLO still nominal. The original merge stays blocked. No lab evidence or deployment approval applies.');
        if(componentOnly===true)item('Component only','These results cover the smaller draft on the same modeled baseline. SSLO provisioning was omitted. The original pair remains blocked.');
        if(componentOnly==='acl')item('Separate merge only','These results cover the new configuration declaration. The TMSH batch remains blocked and its text is unchanged.');
        render(report,draft,component,diagram,hold);pane('vReview');
      }catch(e){if(token===generation){mark('vState','Check inputs','bad');item('Verification stopped',e.message);pane('vReview')}}
      finally{lock(false)}
      return;
    }
    if(editSession?.traffic&&editSession.traffic!==$('vPriorityScenario')?.value){
      invalidate();pane('vConfig');mark('vState','Choose a recording','review');
      text('vInputError','The recording changed. Run the selected comparison or reselect the loaded recording.');
      $('vPriorityBuilder').open=true;$('vPriorityScenario')?.focus();return;
    }
    if(editSession?.http&&editSession.http!==httpChoice()){
      invalidate();pane('vConfig');mark('vState','Check rollback','review');
      text('vInputError','The selected HTTP example differs from the editor. Replay the example or reselect the loaded listener and rollback.');
      $('vHttpBuilder').open=true;$('vHttpService')?.focus();return;
    }
    if(!base||partialLtm){
      const setting=transactionSetting(commands.value);
      if(setting){
        invalidate();pane('vConfig');mark('vState','Change blocked','bad');
        text('vInputError',setting.detail);$('vFile').focus();return;
      }
    }
    if(partialLtm&&firewallCommands(commands.value)){
      invalidate();pane('vConfig');mark('vState','Full baseline needed','bad');
      text('vInputError','The inspected LTM export omits firewall objects. Load the original bigip.conf with its firewall policies and lists to verify this batch and its rollback.');
      $('vFile').focus();return;
    }
    const serviceCleanup=timedMonitorCleanup(commands.value);
    const monitorConflict=serviceCleanup||pairedLtm(commands.value)?.code==='01020036'||combinedMonitorWarning(commands.value);
    if(monitorConflict||combinedAccessWarning(commands.value)){
      invalidate();pane('vConfig');mark('vState','Separate rollback required','bad');
      const known=monitorConflict&&pairedLtm(commands.value);
      if(known?.code)mark('vTx','Rejected by MCPD','bad');
      text('vInputError',(known?.code?'Both lab VEs rejected these exact commands on TMOS 17.5.1.6 build 0.0.25. ':'')+
        (serviceCleanup?serviceMonitorAdvice:monitorConflict?monitorRecoveryAdvice:accessRecoveryAdvice));commands.focus();return;
    }
    if(!planView&&!base&&/^create ltm node \/Common\/qa_(fp|ctl)_node /.test(commands.value)&&emptyMergeEditor()){
      const draft=captureInputs(),token=generation;
      const module=await import('./rc91-faststack-builder.mjs').catch(()=>null);
      if(token!==generation||busy||reading||!sameInputs(draft))return;
      const row=module?.faststackForText(commands.value);
      if(row)loadFaststack(row);
    }
    if(editSession?.faststack&&!$('vFaststackUndo').value.trim()){
      invalidate();pane('vConfig');mark('vState','Input needed','bad');
      text('vInputError','Enter separate rollback commands or reload the transport example.');
      $('vFaststackUndo').focus();return;
    }
    if(!base&&commands.value.trim()&&!planView){
      invalidate();const token=generation;lock(true);
      try{
        const draft=captureInputs(),proposal=commands.value;
        if(draft.doc&&!draft.doc.policy)throw Error('XML is outside this verifier. Use a JSON policy or clear the XML draft first.');
        // Twelve priority batches also appear in the older command archive.
        // Show the exact paired validation once, including its recovery scope.
        const archived=recordedBatch(proposal);
        const paired=archived&&proposal.startsWith('create net vlan ')&&proposal.includes(' min-active-members ')?
          await pairedEdit(proposal):null;
        const recorded=paired?null:archived;
        const ltm=paired??(recorded?null:await labCommands(proposal,true)),service=!!ltm||(!recorded&&tmshDraft(proposal));
        const availability=await availabilityExample(proposal);
        const changes=recorded||service?null:ruleBatch(proposal);
        const original=recorded||service?labBase:ruleModel(changes);
        mark('vState','Checking offline');
        const {tx}=await checkPlan(new File([original],'temporary-model.conf'),proposal);
        const forecast=service||recorded?await tmshForecast(tx,original,proposal,inspectPrefix):null;
        const {waf,recovery}=await checkPolicy(draft);
        const correction=!ltm&&service&&forecast==='REJECTION_RISK'?
          await profileCorrection(tx,original,proposal):null;
        let compare=null;
        if(ltm?.acl&&ltm.bucket!=='A'&&!ltm.transient&&emptyMergeEditor()){
          try{
            const {aclMergePanel}=await import('./rc91-acl-builder.mjs');
            compare=await aclMergePanel(proposal);
          }catch{/* An unavailable comparison never affects the transaction verdict. */}
        }
        if(token!==generation)return;
        if(!sameInputs(draft))throw Error('The inputs changed. Rerun verification.');
        const {passed,findings,blocked,review}=ruleResult(tx,recorded?.count??ltm?.count??changes?.length??proposal.trimEnd().split('\n').length);
        const clean=recorded?.kind==='cleanup'&&tx.status==='PASS'&&tx.forward_status==='PASS'&&
          tx.staged_count===recorded.count&&tx.cancelled===false&&tx.changes?.length===0&&
          tx.change_report?.decision==='NO_CHANGE'&&tx.rollback_gate?.verified===false;
        const rejected=recorded?.kind==='rejected'||ltm?.bucket==='R';
        if(service)showTransactionForecast(ltm,forecast);
        correction?.(draft,token);
        if(availability)item('Administrative settings',availability.note+' No existing sessions, draining or live traffic were checked.');
        else if(editSession?.proposal===proposal&&!editSession.baseline)item('Service example',editSession.note);
        if(compare&&emptyMergeEditor())compare($('vItems'),{
          current:()=>!busy&&!reading&&dialog.open&&token===generation&&emptyMergeEditor()&&sameInputs(draft),
          apply:async(profile,baseline,declaration)=>{
            useLab(profile,baseline,declaration);
            commands.value=proposal;
            await run('acl');
          }
        });
        if(recorded){
          const result=rejected?'rejected the combined fixed-tag transaction with 01070061':'accepted the batch for validation only';
          item('Recorded MCPD result','These commands match the recorded lab test on TMOS 17.5.1.6 build 0.0.25. Both VEs '+result+'. No changes were committed.');
          if(forecast==='REJECTION_RISK')item('Offline prediction','The model predicts a rejection. Check the original dependency and lifecycle findings.');
          if(forecast==='UNKNOWN')item('Offline prediction','Studio could not establish an outcome for this batch.');
          if(clean)item('No net change','This batch includes cleanup. It did not exercise a separate rollback.');
          if(!rejected&&!passed&&!clean)item('Results differ','The current model could not reproduce the recorded acceptance. Do not rely on this batch.');
        }
        const policyReady=!draft.doc||(waf?.status==='PASS'&&recovery?.status==='PASS');
        if(draft.doc){
          exportInputs={...draft,undo:false,policyUndo:recovery?.status==='PASS'};
          mark('vWaf',waf?.status||'Unverified',policyReady?'good':'review');
          text('vCheckpoint',recovery?.status==='PASS'?'The original policy passed the reverse draft check.':'Policy recovery requires review.');
          $('vSavePolicy').disabled=recovery?.status!=='PASS';
          policyDiff(waf);
          item('WAF policy',draft.doc.policy.name+'. Policy and TMSH checks are independent. No policy attachment was tested.');
          for(const f of [...(waf?.findings||[]),...(recovery?.findings||[])].slice(0,60))
            item(f.code,[f.message,f.remediation].filter(Boolean).join(' '));
        }
        text('vReverse','Temporary objects have no device rollback. Add the original configuration to generate rollback commands.');
        const separate=separateRollback(tx,proposal);
        if(separate?.code==='MONITOR_BATCH_RECOVERY')item('Separate rollback required',separate.message);
        mark('vState',!policyReady?'Policy needs review':rejected?'Known rejection':clean?'No net change':separate?'Separate rollback required':blocked?'Modeled risk blocks this change':passed?'Offline rules passed':'Check findings',blocked?'bad':passed&&!review&&!separate&&!rejected&&policyReady?'good':'review');
        mark('vTx',rejected?'Rejected by MCPD':clean?'Cleanup checked':passed?'Model passed':'Unverified');
        mark('vBack','Device unknown');mark('vRisk',blocked?'Blocked by model':review?'Review required':'Model only',blocked?'bad':review?'review':'');
        if(ltm&&!rejected&&ltm.bucket!=='?')mark('vTx',ltm.cleanup?'Cleanup only':'Lab accepted','review');
        if(ltm?.bucket==='R'){
          mark('vState','Change blocked','bad');mark('vRisk','Rejected by MCPD','bad');
        }
        if(service&&!ltm)mark('vTx','Model only','review');
        if((service||recorded)&&forecast!=='ACCEPTANCE_POSSIBLE'&&!rejected){
          mark('vState',forecast==='REJECTION_RISK'?'Possible rejection':forecast==='WARNING_RISK'?'Possible warning':'Check dependencies','review');
          mark('vRisk','Review required','review');
          if(!ltm)mark('vTx','Unverified','review');
        }
        if(ltm?.acl&&!['A','R'].includes(ltm.bucket)){
          mark('vState','Change blocked','bad');
          mark('vTx',ltm.syntaxRefused?'TMSH syntax rejected':'Unverified','bad');
          mark('vRisk',ltm.syntaxRefused?'Cannot stage':'Review required','bad');
        }
        if(forecast==='RESTORED_ONLY'&&!rejected){
          mark('vState','Change blocked','bad');mark('vTx','Full batch only','review');mark('vRisk','Unsafe first edit','bad');
        }else if(ltm?.edit&&(ltm.syntaxRefused||ltm.commandRefused)){
          mark('vState','Change blocked','bad');mark('vTx',ltm.syntaxRefused?'TMSH syntax rejected':'TMSH command refused','bad');mark('vRisk','Cannot stage','bad');
        }else if(ltm?.edit&&!['A','R'].includes(ltm.bucket)){
          mark('vState','Check findings','review');mark('vTx','Unverified','review');mark('vRisk','Review required','review');
        }else if(ltm?.cookieTrial&&ltm.id==='rename-wrong'&&!blocked){
          mark('vState','Review needed','review');mark('vRisk','Offset differs','review');
        }else if(ltm?.edit&&ltm.bucket==='A'&&/-(wrong|partial)$/.test(ltm.id)&&!blocked){
          mark('vState','Review needed','review');mark('vRisk','Incorrect undo','review');
        }else if(ltm?.edit&&ltm.bucket==='A'&&/-(implicit-reverse|restored-pool)$/.test(ltm.id)&&!blocked){
          mark('vState','Review needed','review');mark('vRisk','Settings differ','review');
        }
        if(availability?.unavailable){
          item('No candidates for new connections','Both members are administratively excluded. Keep an eligible member and verify health before changing availability.');
          mark('vState','Change blocked','bad');mark('vRisk','No candidates','bad');
        }else if(availability?.disabled&&!blocked&&ltm?.bucket==='A'&&!ltm.id.endsWith('-wrong')){
          mark('vState','Review needed','review');mark('vRisk','Health unknown','review');
        }
        item('Temporary model',recorded||service?'The local replay starts with an empty lab inventory. No device was contacted.':'Studio assumed existing dependencies and starting values. Add a configuration for device-specific rollback. No device was contacted.');
        for(const message of findings)item('Review',message);
        item('Assumed configuration',original);pane('vReview');
      }catch(e){
        if(token===generation){pane('vConfig');mark('vState','Check inputs','bad');text('vInputError',e.message)}
      }finally{lock(false)}
      return;
    }
    const missing=!base&&!commands.value.trim()&&!planView&&!state().doc?'Enter proposed commands or select Try example.':
      (!base&&commands.value.trim())?'Choose the original bigip.conf file. Your proposed commands are already here.':
      base&&!commands.value.trim()?'Enter the proposed TMSH commands.':'';
    if(missing){
      pane('vConfig');
      mark('vState','Input needed','bad');
      text('vInputError',missing);
      const input=base||!planView?commands:$('vFile');
      input.focus();input.scrollIntoView({block:'center'});
      return;
    }
    invalidate();const token=generation;lock(true);
    try{
      const draft=captureInputs(),{doc}=draft;
      if(doc&&!doc.policy)throw Error('XML is outside this verifier. Use a JSON policy or clear the XML draft first.');
      if(!!base!==!!commands.value.trim())throw Error('Load a configuration and enter the full TMSH batch, or clear both to check only your policy.');
      if(!base&&!doc)throw Error('Load a configuration and batch, or open a JSON policy in Studio.');
      mark('vState','Checking locally…');
      const originalBase=base,proposal=commands.value;
      const synthetic=editSession?.baseline===originalBase&&!!originalBase;
      const stack=synthetic&&editSession.faststack;
      const undo=stack?draft.suppliedUndo:synthetic&&editSession.undo;
      const tx=undo?await inspect(8,originalBase,proposal,'17.5.1.6\n'+undo):
        base?await inspect(7,originalBase,proposal,snapshot?.version||localTarget()):null;
      let supplied,editPanel,transport,traffic,availability;
      const http=synthetic&&editSession.http;
      const scenario=synthetic&&editSession.traffic;
      const serviceEdit=synthetic&&editSession.availability;
      const pastedAvailability=!synthetic&&base&&await availabilityExample(proposal);
      if(serviceEdit){
        if(editSession.proposal===proposal&&tx.forward_status!=='FAIL'){
          const {availabilityReview}=await import('./rc91-availability-builder.mjs');
          availability=await availabilityReview(tx,serviceEdit,originalBase,proposal,undo,
            (flow,script)=>inspect(8,originalBase,proposal,'17.5.1.6\n'+script,flow)).catch(()=>null);
        }
        supplied=availability?.verified===true;
        if(availability?.panel)editPanel={panel:availability.panel};
      }else if(scenario){
        const {trafficComparison}=await import('./rc91-traffic-builder.mjs');
        if(editSession.proposal===proposal&&editSession.undo===undo){
          traffic=await trafficComparison(scenario,tx,originalBase,proposal,undo,
            flow=>inspect(8,originalBase,proposal,'17.5.1.6\n'+undo,flow)).catch(()=>null);
        }
        supplied=traffic?.verified===true;
        if(traffic?.panel)editPanel={panel:traffic.panel};
      }else if(stack){
        const {boundFaststackUndo,faststackDraft,faststackEvidence,faststackComparison}=await import('./rc91-faststack-builder.mjs');
        const forward=await inspectPrefix(originalBase,proposal);
        const forecast=await tmshForecast(forward,originalBase,proposal,inspectPrefix);
        const record=proposal===editSession.proposal&&undo===editSession.undo?
          await faststackEvidence(originalBase,proposal).catch(()=>null):null;
        transport={forecast,record};
        supplied=forward.status==='PASS'&&forecast==='ACCEPTANCE_POSSIBLE'&&
          (!record||(record.bucket==='A'&&!record.trafficReview))&&await boundFaststackUndo(tx,originalBase,proposal,undo);
        const panel=document.createDocumentFragment();
        if(record?.bucket==='A'&&record.id===stack){
          try{
            const {transportPath}=await import('./rc91-faststack-flow.mjs');
            const path=await transportPath(faststackDraft(stack),tx,inspect);
            if(path)panel.append(path);
          }catch{/* Optional packet diagnostics never affect the transaction and rollback verdicts. */}
        }
        if(record?.comparison)panel.append(faststackComparison(record,{
          current:()=>!busy&&!reading&&dialog.open&&token===generation&&sameInputs(draft),inspect,load:applyFaststack
        }));
        if(panel.childElementCount)editPanel={panel};
      }else if(http){
        const {boundHttp,httpReview,httpFlowRequest}=await import('./rc91-http-builder.mjs');
        const check=await boundHttp(tx,originalBase,proposal,undo);
        supplied=check.id===http&&check.verified;
        if(check.id===http){
          // Keep this diagnostic out of the strict verdict and saved report.
          const trace=await inspect(8,originalBase,proposal,'17.5.1.6\n'+undo,JSON.stringify(httpFlowRequest(http))).catch(()=>null);
          editPanel={panel:httpReview(tx,trace,check)};
        }
      }else if(undo){
        const {boundEditUndo}=await import('./rc91-edit-builder.mjs');
        supplied=await boundEditUndo(tx,originalBase,proposal,undo);
        if(supplied&&editSession?.wrong&&editSession.proposal===proposal)
          throw Error('The model unexpectedly accepted a deliberately incorrect rollback. Keep this edit blocked.');
        if(editSession?.proposal===proposal&&proposal.startsWith('modify ltm pool /Common/qa_origin monitor ')&&tx.forward_status==='PASS'){
          try{
            const {editHealthPanel}=await import('./rc91-flow.mjs');
            const panel=await editHealthPanel(tx,originalBase,proposal,undo,
              flow=>inspect(8,originalBase,proposal,'17.5.1.6\n'+undo,flow));
            if(panel)editPanel={panel};
          }catch{/* A missing trace cannot change the supplied rollback verdict. */}
        }
      }
      if(synthetic&&editSession.port&&editSession.proposal===proposal&&tx.forward_status==='PASS'){
        try{
          const {editDestinationPanel}=await import('./rc91-flow.mjs');
          const panel=await editDestinationPanel(tx,originalBase,proposal,undo,
            flow=>inspect(undo?8:7,originalBase,proposal,undo?'17.5.1.6\n'+undo:snapshot?.version,flow),editSession.port);
          if(panel)editPanel={panel};
        }catch{/* No packet diagnostic can change the rollback gate. */}
      }
      const ltm=transport??(!scenario&&!http&&tx&&(pairedLtm(proposal)||tmshDraft(proposal))?
        {record:synthetic?null:await labCommands(proposal),forecast:await tmshForecast(tx,originalBase,proposal,inspectPrefix)}:null);
      const correction=!planView&&!synthetic&&!undo&&!ltm?.record&&ltm?.forecast==='REJECTION_RISK'?
        await profileCorrection(tx,originalBase,proposal):null;
      if(generatedRecovery(tx)&&!await boundRecovery(tx,originalBase,proposal))
        throw Error('Rollback evidence does not match this configuration, change and inverse. Use localhost or HTTPS and rerun verification.');
      const {waf,recovery}=await checkPolicy(draft);
      if(token!==generation)return;
      if(!sameInputs(draft))throw Error('The inputs changed. Rerun verification.');
      report={tx,waf,recovery,device:null,...(ltm?{ltm}: {})};
      if(undo)report.suppliedEdit={verified:supplied};
      if(serviceEdit){
        const suppressed=ltm?.forecast==='REJECTION_RISK';
        if(suppressed)editPanel=null;
        report.availability={empty:!suppressed&&availability?.empty===true,hold:suppressed||availability?.hold!==false,
          trafficVerified:false,deploymentEnabled:false};
        report.syntheticEdit='Populated service model only. No recorded VE result applies. No live rollback was verified.'+
          (editPanel?'':' Availability comparison unavailable. Check the commands or reload the exact example.');
      }else if(scenario){
        report.httpReplay=true;
        report.traffic={source:editPanel?'RC.49':null,scenario:editPanel?scenario:null,
          failed:traffic?.failed??null,hold:traffic?.hold!==false,trafficVerified:false,deploymentEnabled:false};
        report.syntheticEdit=(editPanel?'RC.49 historical comparison on a synthetic starting configuration. ':
          'No matching comparison. Reload the original example and recording to compare. ')+
          'No current traffic or live rollback was verified.';
      }else if(stack){
        report.faststack=true;
        report.syntheticEdit='Synthetic baseline only. '+(transport.record?'Recorded results cover the forward batch only.':
          'No exact transaction record applies to this draft. Reload a fixed example to compare.');
      }else if(http){
        report.httpReplay=true;
        report.syntheticEdit=(editPanel?'Synthetic baseline and request. Only exact command sequences can match the lab records.':
          'The HTTP example changed. No recorded result applies. Replay an unedited example to compare.')+
          ' Offline rollback does not prove live restoration.';
      }else if(synthetic)report.syntheticEdit='Synthetic baseline only. No recorded VE result applies. Offline rollback does not prove live restoration.'+
        (editSession.proposal===proposal?' '+editSession.note:'');
      if(planView&&staged?.batch===commands.value)staged.result=report;
      render(report,draft,null,editPanel);
      if(pastedAvailability){
        item('Administrative settings',pastedAvailability.note+' No recorded VE result applies to this baseline. No live health, draining or traffic was checked.');
        if(pastedAvailability.incomplete){
          item('Incorrect undo','The last command leaves state user-down. A separate generated rollback covers the entire batch including setup. Select Edits only to check the final command against the populated service.');
          if(tx.rollback_gate?.verified)mark('vBack','Whole batch only','review');
        }
      }
      correction?.(draft,token);pane('vReview');
    }catch(e){if(token===generation){mark('vState','Check inputs','bad');item('Verification stopped',e.message);pane('vReview')}}
    finally{lock(false)}
  }
  $('vInspect').onclick=()=>secured(async()=>{
    if(!host()){text('vProfile','Restart in WSL with bash start-wsl.sh --lab to enable the pinned VE.');return}
    if(!confirm('Inspect the standalone lab at '+host()+'? Replace the loaded baseline with the running LTM export? Your batch will be kept for a fresh offline check.'))return;
    const existing=commands.value;reset();commands.value=existing;lock(true);const token=generation;text('vProfile','Checking the pinned VE and matching the running export…');
    try{
      const p=await api('verify/inspect');
      if(token!==generation)return;
      const {base:exported,...profile}=p;
      base=exported;partialLtm=true;snapshot=profile;mark("vTx","Pending");
      deadline=setTimeout(()=>{
        if(snapshot?.id!==profile.id)return;
        snapshot=null;$('vSendBox').hidden=true;$('vSuggestion').hidden=true;
        text('vProfile','Snapshot expired. The export remains available offline. Inspect the VE again to validate.');
        enableSend();
      },Math.max(0,profile.expires-Date.now()));
      const label=p.host+' · TMOS '+p.version+' build '+p.build+' · LTM '+p.level;
      text('vBaseline',label);
      text('vProfile',label+'. Check this identity independently. The snapshot expires in ten minutes. Paste an unwrapped batch in Configuration and verify offline first.');
      const inv=await inspect(0,base,'');
      if(token!==generation)return;
      if(inv.status!=='LOADED')throw Error('The running export could not be parsed. No transaction sent.');
      text('vBaseline',label+' · '+inv.baseline_objects+' objects');
      const pools=(inv.dependency_map?.objects||[]).filter(k=>/^ltm pool \/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(k));
      for(const k of pools.slice(0,500))$('vPool').append(new Option(k.slice(9),k.slice(9)));
      $('vSuggestion').hidden=planView||!pools.length;
      pane('vConfig');
    }catch(e){if(token===generation){reset();commands.value=existing;text('vProfile',e.message)}}
    finally{lock(false)}
  });
  $('vPropose').onclick=async()=>{
    if(busy||!snapshot||!$('vPool').value)return;
    if(commands.value.trim()&&!confirm('Replace the current batch with a monitor test?'))return;
    lock(true);invalidate();const token=generation;
    try{
      const prefix='modify ltm pool '+$('vPool').value+' monitor /Common/';
      const check=await inspect(7,base,prefix+'http',snapshot.version);
      if(token===generation&&snapshot)commands.value=prefix+(check.rollback_gate?.required===false?'tcp':'http');
    }catch(e){mark('vState',e.message,'bad')}finally{lock(false)}
  };
  $('vIP').oninput=enableSend;
  $('vSend').onclick=async()=>{
    enableSend();if($('vSend').disabled)return;
    const token=generation,inspected=snapshot,saved=exportInputs,current=report,address=host();
    const valid=()=>token===generation&&current===report&&saved===exportInputs&&sameInputs(saved)&&
      !saved.merge&&saved.undo&&inspected.host===address&&host()===address&&$('vIP').value===address;
    const changed=()=>{
      if(token!==generation)return;
      invalidate();mark('vState','Checks needed','bad');
      text('vResult','Inputs changed. Inspect the VE and verify the current proposal again.');
    };
    if(!valid())return changed();
    if(!confirm('Validate only on '+address+'? Review the exact commands and all risk findings before continuing.'))return;
    let sent=false;
    lock(true);
    try{
      const bound=await boundRecovery(current.tx,saved.baseline,saved.proposal);
      const {sha256:hashes,decision}=current.tx.change_report;
      if(!bound||!valid()||snapshot!==inspected||!Number.isSafeInteger(inspected.expires)||inspected.expires<=Date.now()||
         typeof inspected.id!=='string'||!inspected.id||
         inspected.sha256!==hashes.baseline||inspected.version!=='17.5.1.6'||inspected.build!=='0.0.25'||
         current.tx.target_version!==inspected.version)return changed();
      snapshot=null;sent=true;$('vSuggestion').hidden=true;$('vSendBox').hidden=true;
      mark('vNative','Checking');text('vResult','Waiting for the VE and the post-check. Do not retry.');
      const result=await api('verify/compare',{id:inspected.id,confirm:address,change:saved.proposal});
      if(!valid())return changed();
      const ok=result.state==='verified';
      if((!ok&&result.state!=='blocked')||result.unchanged!==true||result.validationOnly!==true||
        result.deploymentApproved!==false||result.expires!==inspected.expires||result.expires<=Date.now()||
        result.version!==inspected.version||result.build!==inspected.build||
        result.baseline!==hashes.baseline||result.proposal!==hashes.proposal||result.inverse!==hashes.rollback||
        result.risk!==decision||result.reviewRequired!==(decision==='REVIEW')||
        ![result.profile,result.fullBaseline].every(h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h))||
        (ok&&(result.rehearsed!==true||result.native!=='NATIVE_PASS'||result.agreement!=='BOTH_PASS')))
        throw Error('The VE response did not confirm this proposal, inverse and unchanged snapshot.');
      current.device=result;
      mark('vNative',ok?(result.reviewRequired?'Review required':'Validated'):'Check result',ok&&!result.reviewRequired?'good':'bad');
      const detail=result.native+' · '+result.agreement+' · Running snapshot unchanged. '+
        (ok?'Forward and combined inverse checks passed. No live restoration was performed.':
         'Blocked. '+(result.messageId?'MCPD '+result.messageId+'. ':'')+'Check the proposal and generated inverse. Neither a forward pass alone nor a missing result authorizes this change.')+
        (result.reviewRequired?' Resolve outstanding review findings.':'')+
        ' Deployment is blocked. Inspect again for a new check.';
      text('vResult',detail);item('Trusted VE',detail);
      if(!ok)mark('vState','Native check unresolved','bad');
    }catch(e){if(token===generation){
      mark('vNative','Unverified','bad');mark('vState','Native check unresolved','bad');
      text('vResult',e.message+' Inspect the VE before retrying.');current.device={state:'unverified'};
    }}finally{
      $('vIP').value='';lock(false);
      if(sent&&token===generation)text('vProfile','Snapshot consumed. Inspect again before another comparison.');
    }
  };
  $('vFormat').onchange=()=>{invalidate();format()};
  $('vMerge').oninput=()=>{$('vMergeFile').value='';invalidate();format()};
  $('vMergeFile').onchange=async()=>{
    const file=$('vMergeFile').files[0];if(!file)return;
    invalidate();reading=true;lock(true);const token=generation;
    $('vMerge').value='';
    try{
      if(!file.size||file.size>33554432)throw Error();
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
      if(token===generation)$('vMerge').value=raw;
    }catch{if(token===generation)text('vInputError','Choose a nonempty UTF-8 configuration up to 32 MiB.')}
    finally{reading=false;lock(false)}
  };
  $('vTargetRelease').onchange=()=>invalidate();
  $('vFile').onchange=async()=>{
    const f=$('vFile').files[0];if(!f)return;
    const previous=commands.value,mergeText=$('vMerge').value,kind=$('vFormat').value;reset();$('vMerge').value=mergeText;$('vFormat').value=kind;reading=true;lock(true);const token=generation;
    try{
      if(!f.size||f.size>33554432)throw Error();
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer());
      const inv=await inspect(0,raw,'');
      if(inv.status!=='LOADED'||!inv.baseline_objects)throw Error();
      if(token!==generation)return;
      if(!inv.version&&!/TMSH-VERSION/i.test(raw))headerlessFile=raw;
      base=raw;commands.value=previous;text('vBaseline',f.name+' · '+inv.baseline_objects+' objects');invalidate();
    }catch{if(token===generation){commands.value=previous;text('vBaseline','Choose a readable UTF-8 configuration with objects, up to 32 MiB.')}}
    finally{reading=false;lock(false)}
  };
  function exportCurrent(current,id){
    const saved=exportInputs;
    if(!saved||!current||current!==report||busy||reading||$(id).disabled)return false;
    if(sameInputs(saved))return true;
    invalidate();
    mark('vState','Checks needed','bad');
    item('Download stopped','The inputs changed. Repeat verification before downloading.');
    return false;
  }
  async function saveBound(id){
    const current=report;
    if(!exportCurrent(current,id)||!exportInputs.undo)return;
    const {merge,baseline,profile,proposal}=exportInputs;
    const bind=merge?boundMergeRecovery:boundRecovery;
    const verified=await bind(current.tx,baseline,proposal);
    if(!exportCurrent(current,id))return;
    if(!verified){
      invalidate();
      item('Download stopped','Unable to confirm the rollback for these inputs. Repeat verification.');
      return;
    }
    if(id==='vSaveUndo')download('rollback.tmsh',current.tx.generated_rollback.script,'text/plain');
    else if(merge&&profile)download('modeled-proposal.conf',proposal,'text/plain');
  }
  $('vDownloadConf').onclick=()=>saveBound('vDownloadConf');
  function useLab(profile,baseline,proposal){
    reset();labProfile=profile;base=baseline;
    if($('vLabProfile').options.length)$('vLabProfile').value=profile;
    $('vFormat').value='merge';$('vMerge').value=proposal;
    text('vBaseline','Modeled lab baseline · '+profile.toUpperCase().split(',').join(' + ')+' · TMOS 17.5.1.6 build 0.0.25');
    format();invalidate();
  }
  function attachBuilder(id,load,subject){
    let loading=false;
    $('v'+id+'Builder').ontoggle=async()=>{
      const root=$('v'+id+'Drafts');
      if(!$('v'+id+'Builder').open||loading||root.querySelector('select'))return;
      loading=true;
      try{
        const mount=await load();
        mount(root,{pending:()=>pendingMerge(id==='Remedy'?'comparison':'generator'),apply:async(profile,baseline,proposal,sample)=>{
          if(busy||reading||!merging()||!dialog.open)return;
          const custom=id==='Snat'&&sample;
          if((base||commands.value||$('vMerge').value)&&!confirm('Replace the current inputs with this '+subject+(custom?' draft?':' example?')))return;
          useLab(profile,baseline,proposal);
          await run(false,custom||null);
          return true;
        }});
      }catch{root.textContent='Unable to load '+subject+' examples. Reopen to retry.'}
      finally{loading=false}
    };
  }
  attachBuilder('Remedy',async()=>{
    const [{mountRemedies},{default:data}]=await Promise.all([import('./rc91-remedies.mjs'),import('./rc91-remedy-data.mjs')]);
    return mountRemedies.bind(null,data);
  },'comparison');
  attachBuilder('Triple',async()=>(await import('./rc91-triple-builder.mjs')).mountTripleBuilder,'three-module');
  attachBuilder('Pair',async()=>(await import('./rc91-pair-builder.mjs')).mountPairBuilder,'two-module');
  attachBuilder('Stack',async()=>(await import('./rc91-service-builder.mjs')).mountServiceBuilder,'HTTPS service');
  attachBuilder('Sni',async()=>(await import('./rc91-sni-builder.mjs')).mountSniBuilder,'TLS profile');
  attachBuilder('H2',async()=>(await import('./rc91-h2-builder.mjs')).mountH2Builder,'HTTP profile');
  attachBuilder('HttpOptions',async()=>(await import('./rc91-httpoptions-builder.mjs')).mountHttpOptionsBuilder,'HTTP settings');
  attachBuilder('Routing',async()=>(await import('./rc91-routing-builder.mjs')).mountRoutingBuilder,'HTTP routing');
  attachBuilder('Methods',async()=>(await import('./rc91-methods-builder.mjs')).mountMethodsBuilder,'HTTP method');
  attachBuilder('Iroute',async()=>(await import('./rc91-iroutes-builder.mjs')).mountIrouteBuilder,'iRule routing');
  attachBuilder('Waf',async()=>(await import('./rc91-waf-builder.mjs')).mountWafBuilder,'WAF and LTM routing');
  attachBuilder('Firewall',async()=>(await import('./rc91-firewall-builder.mjs')).mountFirewallBuilder,'firewall policy');
  attachBuilder('Fireports',async()=>(await import('./rc91-fireports-builder.mjs')).mountFireportsBuilder,'firewall port');
  attachBuilder('Tier',async()=>(await import('./rc91-priority-builder.mjs')).mountTierBuilder,'pool availability');
  attachBuilder('Admin',async()=>(await import('./rc91-availability-builder.mjs')).mountAdminBuilder,'node and member');
  attachBuilder('Health',async()=>(await import('./rc91-health-builder.mjs')).mountHealthBuilder,'pool health');
  attachBuilder('Persistence',async()=>(await import('./rc91-persistence-builder.mjs')).mountPersistenceBuilder,'session persistence');
  attachBuilder('Snat',async()=>(await import('./rc91-snat-builder.mjs')).mountSnatBuilder,'source address translation');
  attachBuilder('Gateway',async()=>(await import('./rc91-gateways-builder.mjs')).mountGatewayBuilder,'routed service');
  attachBuilder('Sites',async()=>(await import('./rc91-sites-builder.mjs')).mountSitesBuilder,'DNS service');
  attachBuilder('Dnswaf',async()=>(await import('./rc91-dnswaf-builder.mjs')).mountDnswafBuilder,'DNS and WAF routing');
  attachBuilder('Edge',async()=>(await import('./rc91-edge-builder.mjs')).mountEdgeBuilder,'DNS and HTTPS firewall');
  attachBuilder('Access',async()=>(await import('./rc91-access-builder.mjs')).mountAccessBuilder,'access service');
  attachBuilder('Selection',async()=>(await import('./rc91-selection-builder.mjs')).mountSelectionBuilder,'listener selection');
  $('vLabBaseline').ontoggle=async()=>{
    if(!$('vLabBaseline').open||$('vLabProfile').options.length)return;
    try{
      const {default:index}=await import('./rc88-mcpd-index.mjs');
      if(!$('vLabProfile').options.length)for(const profile of new Set(index.rows.map(r=>r[2])))
        $('vLabProfile').add(new Option(profile.toUpperCase().split(',').join(' + '),profile));
      if(labProfile)$('vLabProfile').value=labProfile;
    }catch{text('vInputError','Unable to load the local lab profiles.')}
  };
  // Apply before a paste can invalidate the pending baseline selection.
  $('vUseLab').onclick=()=>{
    try{
      const profile=$('vLabProfile').value;
      if(!profile||busy||reading||!merging())return;
      if((base||commands.value)&&!confirm('Replace the baseline and clear any TMSH commands? The proposed merge stays in the editor.'))return;
      useLab(profile,modeledBaseline(profile),$('vMerge').value);
      $('vMerge').focus();
    }catch{text('vInputError','Unable to load this modeled baseline.')}
  };
  async function openReview(source){
    if(planView||busy||reading)return;
    if(!merging()){
      $('vFormat').value='merge';
      invalidate();format();
    }
    pane('vConfig');
    $('vReviewEditor').open=true;
    const token=generation;
    await ensureReviews();
    if(token!==generation||!merging()||!dialog.open||$('vConfig').hidden)return;
    const menu=$('vReviewChoice');
    if(!menu||!Array.from(menu.options).some(option=>option.value===source)){
      text('vInputError','This review could not be loaded. Return to Qualification and retry.');
      return;
    }
    menu.value=source;menu.dispatchEvent(new Event('change',{bubbles:true}));
    menu.focus();menu.scrollIntoView({block:'center'});
  }
  let reviewLoading;
  $('vReviewEditor').ontoggle=ensureReviews;
  function ensureReviews(){
    const root=$('vReviewDrafts');
    if(!$('vReviewEditor').open||root.querySelector('select'))return;
    return reviewLoading??=loadReviews(root).finally(()=>{reviewLoading=null});
  }
  async function loadReviews(root){
    root.textContent='Loading review examples…';
    try{
      const {mountReviews}=await import('./rc88-review-editor.mjs');
      await mountReviews(root,{
        pending:()=>pendingMerge('review'),
        inspect:data=>inspect(data.mode,data.base,data.change,data.target),
        apply:async(profile,baseline,proposal)=>{
          if(busy||reading||!merging())return;
          if((base||commands.value||$('vMerge').value)&&!confirm('Replace current inputs with this modeled baseline and proposal?'))return;
          useLab(profile,baseline,proposal);await run();
        }
      });
    }catch{root.textContent='Unable to load the offline examples. Reopen this section to retry.'}
  }
  $('vExamples').ontoggle=async()=>{
    if(!$('vExamples').open||$('vExample').options.length)return;
    try{
      const {ltmExamples:examples}=await import('./rc88-ltm-examples.mjs');
      const menu=$('vExample');
      if(menu.options.length)return;
      examples.forEach((r,i)=>{if(r.fixIndex!==null)menu.add(new Option(r.name,String(i)))});
      menu.onchange=()=>text('vExplanation',examples[menu.value].explanation);
      menu.onchange();
      const compare=async fix=>{
        const token=generation;
        const {replayConfig,replayProfile}=await import('./merge-generator.mjs');
        const row=examples[menu.value];
        if(token!==generation||busy||reading||!merging())return;
        if((base||commands.value||$('vMerge').value)&&!confirm('Replace current inputs with the ASM + LTM lab example?'))return;
        useLab(replayProfile,replayConfig,(fix?examples[row.fixIndex]:row).text);
        await run();
      };
      $('vTryExample').onclick=()=>compare(false);
      $('vTryFix').onclick=()=>compare(true);
    }catch{text('vInputError','Unable to load the LTM examples.')}
  };
  $('vKind').onchange=()=>{
    pendingMerge('generator');
    const kind=$('vKind').value;
    $('vFirstLabel').hidden=!['service','node'].includes(kind);
    $('vServiceInputs').hidden=kind!=='service';
    if(Object.hasOwn(firstAddress,kind))$('vFirst').value=firstAddress[kind];
  };
  $('vGenerate').onclick=async()=>{
    if(busy||reading||!merging())return;
    const token=generation;
    try{
      const {generateMerge,replayConfig,replayProfile}=await import('./merge-generator.mjs');
      if(token!==generation||busy||reading||!merging())return;
      const proposal=generateMerge({kind:$('vKind').value,prefix:$('vPrefix').value,
        first:$('vFirst').value,second:$('vSecond').value,vip:$('vVip').value});
      if((base||commands.value||$('vMerge').value)&&!confirm('Replace the current baseline and proposal with the generated lab configuration?'))return;
      useLab(replayProfile,replayConfig,proposal);await run();
    }catch(e){text('vInputError',e.message)}
  };
  let syncFaststack,loadingFaststack=false;
  function loadFaststack(row){
    base=labBase;commands.value=row.text;$('vFaststackUndo').value=row.undo;
    editSession={baseline:base,proposal:row.text,faststack:row.id,undo:row.undo};
    syncFaststack?.(row);
    text('vBaseline','Synthetic transport lab · TMOS 17.5.1.6');
    format();invalidate();
  }
  async function applyFaststack(row){
    if(busy||reading||planView||merging()||!dialog.open)return false;
    if((base||commands.value||$('vMerge').value||$('vFile').files.length||$('vMergeFile').files.length)&&
       !confirm('Replace the current baseline, proposal and rollback with this transport example and verify offline?'))return false;
    reset();loadFaststack(row);await run();return true;
  }
  $('vFaststackUndo').oninput=invalidate;
  $('vFaststackBuilder').ontoggle=async()=>{
    const root=$('vFaststackDrafts');
    if(!$('vFaststackBuilder').open||loadingFaststack||syncFaststack)return;
    loadingFaststack=true;
    try{
      const {mountFaststackBuilder,faststackDraft}=await import('./rc91-faststack-builder.mjs');
      syncFaststack=mountFaststackBuilder(root,{pending:invalidate,apply:applyFaststack});
      if(editSession?.faststack)syncFaststack(faststackDraft(editSession.faststack));
    }catch{root.textContent='Unable to load transport examples. Reopen to retry.'}
    finally{loadingFaststack=false}
  };
  let loadingAcl=false;
  $('vAclBuilder').ontoggle=async()=>{
    const root=$('vAclDrafts');
    if(!$('vAclBuilder').open||loadingAcl||root.querySelector('select'))return;
    loadingAcl=true;
    try{
      const {mountAclBuilder}=await import('./rc91-acl-builder.mjs');
      mountAclBuilder(root,{pending:invalidate,apply:async proposal=>{
        if(busy||reading||planView||merging()||!dialog.open)return;
        if((base||commands.value||$('vMerge').value)&&!confirm('Replace the current baseline and proposal with this AFM transaction and verify offline?'))return;
        reset();commands.value=proposal;
        text('vBaseline','AFM transaction example · TMOS 17.5.1.6');
        await run();
      }});
    }catch{root.textContent='Unable to load AFM transactions. Reopen to retry.'}
    finally{loadingAcl=false}
  };
  let loadingHttp=false;
  $('vHttpBuilder').ontoggle=async()=>{
    const root=$('vHttpDrafts');
    if(!$('vHttpBuilder').open||loadingHttp||root.querySelector('select'))return;
    loadingHttp=true;
    try{
      const {mountHttpBuilder}=await import('./rc91-http-builder.mjs');
      mountHttpBuilder(root,{pending:invalidate,apply:async row=>{
        if(busy||reading||planView||merging()||!dialog.open)return;
        if((base||commands.value||$('vMerge').value||$('vFile').files.length||$('vMergeFile').files.length)&&
          !confirm('Replace the baseline, proposal and rollback with this HTTP example and replay it offline?'))return;
        reset();base=row.baseline;commands.value=row.proposal;
        editSession={baseline:base,proposal:row.proposal,http:row.id,undo:row.undo};
        format();
        text('vBaseline','Synthetic HTTP lab · TMOS 17.5.1.6');
        await run();
      }});
    }catch{root.textContent='Unable to load the HTTP lab. Reopen to retry.'}
    finally{loadingHttp=false}
  };
  let loadingTraffic=false;
  $('vPriorityBuilder').ontoggle=async()=>{
    const root=$('vPriorityDrafts');
    if(!$('vPriorityBuilder').open||loadingTraffic||root.querySelector('select'))return;
    loadingTraffic=true;
    try{
      const {mountTrafficBuilder}=await import('./rc91-traffic-builder.mjs');
      mountTrafficBuilder(root,{pending:invalidate,apply:async(row,scenario)=>{
        if(busy||reading||planView||merging()||!dialog.open)return;
        if((base||commands.value||$('vMerge').value||$('vFile').files.length||$('vMergeFile').files.length)&&
          !confirm('Replace the baseline, proposal and rollback with the priority example and compare the selected recording offline?'))return;
        reset();base=row.base;commands.value=row.change;
        editSession={baseline:base,proposal:row.change,traffic:scenario,undo:row.rollback};
        format();
        text('vBaseline','Synthetic HTTP priority service · TMOS 17.5.1.6');
        await run();
      }});
    }catch{root.textContent='Unable to load the traffic comparison. Reopen to retry.'}
    finally{loadingTraffic=false}
  };
  let loadingAvailability=false;
  $('vAvailabilityBuilder').ontoggle=async()=>{
    const root=$('vAvailabilityDrafts');
    if(!$('vAvailabilityBuilder').open||loadingAvailability||root.querySelector('select'))return;
    loadingAvailability=true;
    try{
      const {mountAvailabilityBuilder}=await import('./rc91-availability-builder.mjs');
      mountAvailabilityBuilder(root,{pending:invalidate,apply:async row=>{
        if(busy||reading||planView||merging()||!dialog.open)return;
        if((base||commands.value||$('vMerge').value||$('vFile').files.length||$('vMergeFile').files.length)&&
          !confirm('Replace the baseline, proposal and rollback with this availability example and verify offline?'))return;
        reset();base=row.base;commands.value=row.proposal;
        editSession={baseline:base,proposal:row.proposal,availability:row.id,undo:row.undo,note:row.note};
        format();
        text('vBaseline',base?'Synthetic HTTP priority pool · TMOS 17.5.1.6':'Whole availability batch · empty lab model');
        await run();
      }});
    }catch{root.textContent='Unable to load the availability examples. Reopen to retry.'}
    finally{loadingAvailability=false}
  };
  let loadingEdits=false;
  $('vEditBuilder').ontoggle=async()=>{
    const root=$('vEditDrafts');
    if(!$('vEditBuilder').open||loadingEdits||root.querySelector('select'))return;
    loadingEdits=true;
    try{
      const {mountEditBuilder}=await import('./rc91-edit-builder.mjs');
      mountEditBuilder(root,{pending:invalidate,apply:async(baseline,proposal,note,wrong,undo,port)=>{
        if(busy||reading||planView||merging()||!dialog.open)return;
        if((base||commands.value||$('vMerge').value||$('vFile').files.length||$('vMergeFile').files.length)&&
          !confirm('Replace the current baseline and proposal with '+(baseline?'a synthetic service and edits':'the whole service batch')+' and verify offline?'))return;
        reset();base=baseline;commands.value=proposal;
        editSession={baseline,proposal,note,wrong,undo,port};
        format();
        text('vBaseline',baseline?'Synthetic pool service · TMOS 17.5.1.6':'Whole service batch · empty lab model');
        await run();
      }});
    }catch{root.textContent='Unable to load service edits. Reopen to retry.'}
    finally{loadingEdits=false}
  };
  $('vLtmTrial').onclick=async()=>{
    if((base||commands.value||$('vMerge').value)&&!confirm('Replace current inputs with the LTM pool threshold example?'))return;
    reset();commands.value=ltmExample;
    text('vBaseline','LTM pool threshold example · TMOS 17.5.1.6');
    await run();
  };
  $('vRecorded').onclick=()=>{
    if((base||commands.value||$('vMerge').value)&&!confirm('Replace the current inputs with the lab example?'))return;
    reset();commands.value=example;
    text('vBaseline','Lab example. Select Verify offline to compare the commands with recorded MCPD results.');invalidate();
  };
  $('vSample').onclick=()=>{
    if((base||commands.value||$('vMerge').value)&&!confirm('Replace the current baseline and proposal with the example?'))return;
    reset();base=sample;commands.value=batch;text('vBaseline','Example · Shop · TMOS 17.5.1.6');invalidate();
  };
  $('vRun').onclick=run;$('vClear').onclick=reset;commands.oninput=()=>{
    if(!base)text('vBaseline','No baseline selected');
    invalidate();
  };
  $('vReviewDrafts').addEventListener('change',e=>{
    if(e.target.id==='vReviewChoice')invalidate();
  });
  $('vSave').onclick=()=>{
    if(exportCurrent(report,'vSave'))download('change-review.json',JSON.stringify(report,null,2));
  };
  $('vSaveUndo').onclick=()=>saveBound('vSaveUndo');
  $('vSavePolicy').onclick=()=>{
    if(busy||reading||$('vSavePolicy').disabled||!exportInputs?.policyUndo)return;
    if(!sameInputs(exportInputs)){
      invalidate();mark('vState','Checks needed','bad');
      item('Download stopped','The policy or change inputs changed. Repeat verification before downloading.');
      return;
    }
    download('original-policy.json',exportInputs.originalRaw);
  };
  function open(plan){
    const changed=planView!==plan;
    planView=plan;
    if(changed)$('vQualification').replaceChildren();
    $('vInstructions').hidden=plan;
    commands.readOnly=plan;
    $('vSample').hidden=$('vRecorded').hidden=$('vLtmTrial').hidden=plan;
    $('vClear').hidden=plan;
    $('vSuggestion').hidden=plan||!snapshot||!$('vPool').options.length;
    dialog.querySelector('[data-v="vPolicy"]').hidden=plan;
    text('verifyClose',plan?'Back to plan':'Back to Studio');
    if(changed||!report)invalidate();
    format();pane('vConfig');dialog.showModal();
  }
  $('openVerify').onclick=()=>open(false);
  $('verifyClose').onclick=$('vReturn').onclick=()=>dialog.close();
  dialog.oncancel=e=>{if(busy)e.preventDefault()};
  for(const b of dialog.querySelectorAll('[data-v]'))b.onclick=()=>pane(b.dataset.v);
  window.addEventListener('beforeunload',e=>{if(busy||reading||commands.value.trim()||$('vMerge').value.trim()){e.preventDefault();e.returnValue=true}});
  async function checkPlan(file,proposal){
    if(!file?.size||file.size>33554432)throw Error('Choose a nonempty bigip.conf up to 32 MiB.');
    let original;
    try{original=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())}
    catch{throw Error('Choose a readable UTF-8 bigip.conf file.')}
    const inventory=await inspect(0,original,'');
    if(inventory.status!=='LOADED'||!inventory.baseline_objects)
      throw Error('This file has no readable BIG-IP objects. Choose the original bigip.conf, not a policy or plan export.');
    const tx=await inspect(7,original,proposal);
    if(generatedRecovery(tx)&&!await boundRecovery(tx,original,proposal))
      throw Error('Could not confirm the exact rollback for this file. Use localhost or HTTPS and retry.');
    return {tx,waf:null,recovery:null,device:null};
  }
  reset();return {invalidate,clear,inspect,checkPlan,checkDeclaration:(text,access=false)=>inspect(1,
    'sys global-settings { hostname lab.example.invalid }\n'+(access?'sys provision apm { level nominal }\n':''),text,'17.5.1.6'),openPlan:()=>open(true),detachPlan(){staged=null},
  async bindPlan(current,batch,revision){
    const saved=exportInputs;
    const matches=()=>current&&current===this.evidence(batch,revision)&&saved&&saved===exportInputs&&
      !saved.merge&&saved.baseline===base&&saved.proposal===batch&&saved.profile===labProfile;
    return matches()&&await boundRecovery(current.tx,saved.baseline,batch)&&matches();
  },evidence(batch,revision){
    return !busy&&!reading&&report&&staged?.result===report&&commands.value===batch&&staged.batch===batch&&staged.revision===revision?report:null;
  },stage(batch,revision){
    if(commands.value!==batch&&commands.value&&!confirm('Replace the current verifier batch?'))return false;
    staged={batch,revision};commands.value=batch;invalidate();return true;
  }};
}
