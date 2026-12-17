import {check} from './policy.mjs';
import {assess,inventory,propose} from './coverage.mjs';

const labels={missing:'Not in installed inventory',membership:'Check policy membership',disabled:'Disabled',
  staging:'In staging',monitor:'Block action off',unknown:'Unconfirmed',review:'Review required',configured:'Block settings present'};
const scopeKey=r=>JSON.stringify([r.application,r.deployment]);
const yes=value=>value===true?'yes':value===false?'no':'unknown';
const digest=async raw=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw))),
  b=>b.toString(16).padStart(2,'0')).join('');

export function protection({$,el,api,work,download,role,canEdit,clear,reviewDraft,changed}){
  const panel=$('coveragePanel'),select=$('coverageTarget'),run=$('coverageRun'),summary=$('coverageSummary'),save=$('coverageExport');
  let generation=0,data,report,assessments;
  function discard(){
    generation++;report=assessments=null;summary.textContent='';save.hidden=true;run.disabled=!select.value;
  }
  function reset(){
    data=null;select.replaceChildren();panel.hidden=true;discard();$('coverageHint').textContent='';
  }
  function load(result){
    data=result;
    const {original,connection,label}=work.state();
    if(!['admin','operator','analyst'].includes(role())||!data.rows.length)return;
    panel.hidden=false;
    const enabled=!!original?.policy;
    $('coverageHint').textContent=enabled?
      (connection?'Read installed signatures and policy settings from '+label+'. ':'Offline export. Only administrator mappings and explicit policy overrides are available. ')+
      'Choose the deployment served by this policy. Studio cannot verify the route association.':
      'Choose Manage BIG-IP policies on Start, open the JSON policy from BIG-IP, then select Review CVE coverage in Protection.';
    if(role()==='admin')$('coverageHint').textContent+=' '+(data.mappings?.length||0)+' administrator references.';
    select.parentElement.hidden=run.hidden=!enabled;
    if(!enabled)return;
    select.add(new Option('All findings · choose a deployment',''));
    const seen=new Set();
    for(const row of data.rows){
      const key=scopeKey(row);
      if(!seen.has(key))select.add(new Option(row.application+' / '+row.deployment,key));
      seen.add(key);
    }
    run.textContent=connection?'Check BIG-IP signatures':'Check exported settings';
    discard();
  }
  select.onchange=()=>{discard();changed()};
  run.onclick=async()=>{
    discard();changed();
    const id=generation,scope=select.value;
    const snapshot=work.state(),{original,doc,connection}=snapshot;
    const rows=data.rows.filter(r=>scopeKey(r)===scope);
    if(!rows.length||!original?.policy)return;
    run.disabled=true;summary.className='';
    summary.textContent=connection?'Reading BIG-IP signature inventory and policy settings…':'Checking explicit settings…';
    try{
      const [application,deployment]=JSON.parse(scope);
      check(crypto.subtle,'Open Studio over HTTPS or localhost to verify policy hashes.');
      const hash=await digest(original.raw),draftHash=original.raw===doc.raw?hash:await digest(doc.raw);
      if(id!==generation)return;
      const cves=new Set(rows.map(r=>r.cve));
      const result=connection?await api('bigip/coverage',{id:connection.id,policy:connection.policy,original:hash,application,deployment,reviewDigest:data.reviewDigest}):
        {...inventory(cves,data.mappings).finishOffline(),offline:true,original:hash,checkedAt:Date.now(),
          policy:original.policy.name,mode:original.policy.enforcementMode};
      if(id!==generation)return;
      check(result.original===hash&&snapshot.generation===work.state().generation,'Draft changed. Run the review again.');
      const groups=assess(result,original.policy,doc.policy);
      const findings=[...cves].map(cve=>({cve,matches:groups.get(cve)||[]}));
      const gaps=findings.filter(f=>f.matches.some(s=>['missing','disabled','staging','monitor','membership'].includes(s.state))).length;
      const unknown=findings.filter(f=>!f.matches.length).length;
      const {sources,matches,...evidence}=result;
      report={...evidence,application,deployment,findings,draftHash,draftMode:doc.policy.enforcementMode,draftGeneration:snapshot.generation,
        notice:'Operator-selected deployment. Configuration evidence only. Route coverage and remediation require independent verification.'};
      assessments=groups;
      summary.textContent=(result.offline?'Offline check':result.total+' installed · '+result.withReferences+' with recognized CVE references · '+result.policyCount+' policy entries')+
        ' · '+gaps+' CVEs with gaps · '+unknown+' without a mapping. Verify exclusions and actual enforcement on the VE.';
      save.hidden=false;changed();
    }catch(e){
      if(id===generation){summary.className='bad';summary.textContent=e.message;report=assessments=null;save.hidden=true;changed()}
    }finally{if(id===generation)run.disabled=false}
  };
  save.onclick=()=>{if(report)download('signature-review.json',JSON.stringify(report,null,2))};
  function preview(box,m){
    check(canEdit(),'Finish cleanup and purge active replay traffic before changing the draft.');
    const before=work.state();
    check(report&&before.generation===report.draftGeneration,'Recheck the current draft.');
    check(Date.now()-report.checkedAt<900000,'Review is over 15 minutes old. Read the current settings again.');
    const next=propose(before.doc,m.id);
    const area=el('div');area.className='signaturePreview';
    area.append(el('b','Draft only · signature '+m.id),
      el('p','Enable blocking and turn off staging for this signature in the draft. This can block legitimate requests. Global enforcement, signature sets and the source device stay unchanged.'));
    const current=before.doc.policy.signatures?.find(x=>String(x.signatureId)===m.id);
    for(const [field,value] of Object.entries(m.changes))area.append(el('p',field+' · '+(current?.[field]??'inherit')+' → '+value));
    const apply=el('button','Apply to draft and test'),cancel=el('button','Cancel');
    apply.className='primary';
    apply.onclick=()=>{
      if(!canEdit()||!report||before.generation!==work.state().generation||Date.now()-report.checkedAt>=900000){
        area.replaceChildren(el('p','Review expired or changed. Check signatures again.'));return;
      }
      clear();work.commit(next,'overview',[]);reviewDraft();
    };
    cancel.onclick=()=>area.remove();
    area.append(apply,cancel);box.querySelector('.signaturePreview')?.remove();box.append(area);
    area.scrollIntoView({block:'nearest'});
  }
  function attach(box,row){
    if(!report||!assessments)return;
    const matches=assessments.get(row.cve)||[],section=el('div');
    section.className='signatureEvidence';
    if(!matches.length)section.append(el('p','Coverage unknown · no exact mapping. Check the F5 signature references and update package.'));
    for(const m of matches){
      const detail=el('details'),rule=m.rule;
      detail.append(el('summary','#'+m.id+' · '+labels[m.state]));
      detail.append(el('p',m.source==='device'?'BIG-IP CVE reference':'Administrator reference · '+m.reviewedAt+' · '+m.source));
      if(!report.offline)detail.append(el('p','Revision '+(m.installed?.revision||'unknown')+' · policy '+report.mode+
        ' · enabled '+yes(rule?.enabled)+' · staging '+yes(rule?.staging)+' · block '+yes(rule?.block)));
      const d=m.draftRule;
      detail.append(el('p',d?'Draft override · enabled '+yes(d.enabled)+' · staging '+yes(d.staging)+' · block '+yes(d.block):
        'No unambiguous draft override. Verify inherited settings.'));
      detail.append(el('p',m.advice));
      if(m.reasons.length)detail.append(el('p',m.reasons.join(' ')));
      if(row.status!=='fixed'&&Object.keys(m.changes).length){
        if(!canEdit()){detail.append(el('p','Finish replay cleanup before editing.'));section.append(detail);continue}
        const btn=el('button','Preview sandbox change');
        btn.onclick=()=>{try{preview(detail,m)}catch(e){summary.textContent=e.message;summary.className='bad'}};
        detail.append(btn);
      }
      section.append(detail);
    }
    box.append(section);
  }
  return {load,reset,attach,includes:r=>!select.value||scopeKey(r)===select.value,mappingDigest:()=>data?.mappingDigest};
}
