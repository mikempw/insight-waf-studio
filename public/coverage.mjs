import {check} from './policy.mjs';
import {edit,list,object} from './document.mjs';

const cve=/^CVE-\d{4}-\d{4,19}$/;
const token=/^[A-Za-z0-9_-]{1,160}$/;
const bool=x=>typeof x==='boolean'?x:null;
export function signatureID(raw){
  if(typeof raw!=='string'&&typeof raw!=='number')return '';
  const id=String(raw);
  return /^[1-9]\d{0,9}$/.test(id)&&Number(id)<=4294967295?id:'';
}
// Exact machine references only. Names, descriptions, regexes and arbitrary
// links can contain unrelated CVE text. No device-supplied URL is requested.
function reference(value){
  if(object(value)){
    const kind=value.type??value.system??value.referenceType;
    if(kind!==undefined&&String(kind).toUpperCase()!=='CVE')return '';
    const text=value.cve??value.value??value.reference??value.referenceValue??value.id??value.url;
    if(kind&&typeof text==='string'&&/^\d{4}-\d{4,19}$/.test(text))return 'CVE-'+text;
    value=text;
  }
  if(typeof value!=='string'||value.length>256)return '';
  const text=value.trim().toUpperCase();
  if(cve.test(text))return text;
  return /^(?:HTTPS:\/\/NVD\.NIST\.GOV\/VULN\/DETAIL\/|HTTPS:\/\/WWW\.CVE\.ORG\/CVERecord\?ID=|HTTPS:\/\/CVE\.MITRE\.ORG\/CGI-BIN\/CVENAME\.CGI\?NAME=)(CVE-\d{4}-\d{4,19})$/i.exec(text)?.[1]||'';
}
function flags(row){
  const value=row?.inPolicy;
  return {enabled:bool(row?.enabled),staging:bool(row?.performStaging),block:bool(row?.block),
    inPolicy:value==='true'?true:value==='false'?false:bool(value),prior:bool(row?.isPriorRuleEnforced)};
}
export function mappingFile(input,now=Date.now()){
  check(input?.version===1&&Array.isArray(input.mappings)&&input.mappings.length>0&&input.mappings.length<=5000,
    'Use a version 1 reference file with 1–5,000 mappings.');
  const seen=new Set();
  return input.mappings.map(r=>{
    const id=signatureID(r?.signatureId),date=Date.parse(r?.reviewedAt);
    check(id&&typeof r.cve==='string'&&cve.test(r.cve)&&typeof r.source==='string'&&
      /^https:\/\/(?:my\.f5\.com|techdocs\.f5\.com|docs\.f5\.com|clouddocs\.f5\.com|www\.f5\.com)\/[a-zA-Z0-9._/-]{1,300}$/.test(r.source)&&
      typeof r.reviewedAt==='string'&&Number.isFinite(date)&&date<=now&&new Date(date).toISOString().slice(0,10)===r.reviewedAt,
      'Each mapping needs an exact CVE, numeric signature ID, F5 HTTPS source and review date (YYYY-MM-DD).');
    check(!seen.has(r.cve+':'+id),'Duplicate CVE and signature pair.');seen.add(r.cve+':'+id);
    return {cve:r.cve,signatureId:id,source:r.source,reviewedAt:r.reviewedAt};
  });
}

// The connector feeds pages into this reducer and discards raw device bodies.
// Keep only joins and evidence for watched CVEs.
export function inventory(cves,mappings=[]){
  const watched=new Set(cves),links=new Map(),installed=new Map(),rules=new Map(),byCve=new Map();
  let pairs=0,withReferences=0;
  function add(code,id,origin){
    if(!watched.has(code))return;
    if(!byCve.has(code))byCve.set(code,new Map());
    const group=byCve.get(code);
    if(!group.has(id))check(++pairs<=5000,'Too many matches. Narrow the application scope.');
    group.set(id,origin);
  }
  for(const r of mappings)add(r.cve,r.signatureId,{source:r.source,reviewedAt:r.reviewedAt});
  function catalog(row){
    const id=signatureID(row?.signatureId);
    check(id&&!installed.has(id),'Missing or duplicate installed signature ID.');
    if(row.id!==undefined){
      check(typeof row.id==='string'&&token.test(row.id)&&!links.has(row.id),'Invalid or duplicate signature resource ID.');
      links.set(row.id,id);
    }
    const rev=row.revision;
    installed.set(id,{revision:(typeof rev==='string'||typeof rev==='number')&&/^[0-9]{1,15}$/.test(String(rev))?String(rev):null,
      custom:bool(row.isUserDefined)});
    const codes=new Set();
    for(const field of ['references','cves','cve','cveIds']){
      const raw=row[field];
      for(const item of Array.isArray(raw)?raw:[raw]){
        const code=reference(item);
        if(code)codes.add(code);
      }
    }
    if(codes.size)withReferences++;
    for(const code of codes)add(code,id,{source:'device'});
  }
  function policy(row){
    const link=row?.signatureReference?.link;
    const local=typeof link==='string'&&/^(?:https:\/\/localhost)?\/mgmt\/tm\/asm\/signatures\/([a-zA-Z0-9_-]{1,160})(?:\?ver=[0-9.]+)?$/.exec(link);
    const ids=[];
    if(link!==undefined)ids.push(links.get(local?.[1]));
    if(row?.signature?.id!==undefined)ids.push(links.get(row.signature.id));
    if(row?.signatureId!==undefined)ids.push(signatureID(row.signatureId));
    if(row?.signature?.signatureId!==undefined)ids.push(signatureID(row.signature.signatureId));
    const id=ids[0];
    check(id&&ids.every(x=>x===id)&&installed.has(id)&&!rules.has(id),
      'Cannot join a policy signature to a unique installed ID. Check the API format or refresh inventory.');
    rules.set(id,flags(row));
  }
  function finish(offline=false){
    check(offline||installed.size,'The installed signature inventory is empty.');
    const matches=[];
    for(const [code,group] of byCve)for(const [id,origin] of group){
      matches.push({cve:code,id,...origin,installed:installed.get(id)??null,rule:rules.get(id)??null});
    }
    return {total:installed.size,withReferences,policyCount:rules.size,matches};
  }
  return {catalog,policy,finish:()=>finish(),finishOffline:()=>finish(true)};
}

function overrideIndex(p){
  const indexed=new Map();
  if(p.signatures!==undefined&&!Array.isArray(p.signatures))return null;
  for(const item of list(p.signatures)){
    if(!object(item)||'$ref' in item||'$action' in item)return null;
    const id=signatureID(item.signatureId);
    if(!id)return null;
    indexed.set(id,indexed.has(id)?null:item);
  }
  return indexed;
}
function ruleState(row){
  if(!row.installed)return ['missing','Check the signature update package and the vendor reference.'];
  if(row.installed.custom)return ['unknown','Check the custom signature and its reference with its owner.'];
  if(!row.rule||row.rule.inPolicy===false)return ['membership','Verify policy membership and signature sets on BIG-IP.'];
  if(row.rule.enabled===false)return ['disabled','Review the exception and test enabling this signature on the VE.'];
  if(row.rule.staging===true)return ['staging',row.rule.prior?'A prior revision may still be enforced. Test the current revision on the VE.':'Review staging events and test enforcement on the VE.'];
  if(row.rule.block===false)return ['monitor','Check the signature block action and compare with representative traffic.'];
  if(row.rule.enabled!==true||row.rule.staging!==false||row.rule.block!==true)return ['unknown','Verify inherited or missing action flags on BIG-IP.'];
  return ['configured','Verify attachment, exclusions, matching routes and behavior on the VE.'];
}
export function assess(report,original,draft){
  const source=overrideIndex(original),target=overrideIndex(draft);
  const maps=new Map();
  const blocks=p=>{
    const vs=list(p['blocking-settings']?.violations).filter(v=>v?.name==='VIOL_ATTACK_SIGNATURE');
    return vs.length===1&&vs[0].block===true&&!('$action' in vs[0]);
  };
  const blocksSource=blocks(original),blocksDraft=blocks(draft);
  for(const m of report.matches){
    const initial=source?.get(m.id),current=target?.get(m.id);
    const ambiguous=!source||!target||initial===null||current===null;
    const conflicting=initial&&m.rule&&Object.entries(flags(initial)).some(([k,v])=>v!==null&&m.rule[k]!==null&&m.rule[k]!==v);
    let [state,advice]=ruleState(m);
    if(report.offline){
      state='unknown';advice='Check installation and membership on the source BIG-IP.';
      if(initial)advice+=' Exported override only. Enabled '+(initial.enabled??'unspecified')+', staging '+(initial.performStaging??'unspecified')+', block '+(initial.block??'unspecified')+'.';
    }
    const reasons=[];
    const mode=report.mode;
    if(mode==='transparent')reasons.push('Transparent mode cannot enforce blocking.');
    if(mode!=='blocking'&&mode!=='transparent')reasons.push('Policy mode is unknown.');
    if(report.active!==true)reasons.push('Active attachment is unverified.');
    if(report.pending!==false)reasons.push('Verify applied policy changes.');
    if(!m.installed?.revision)reasons.push('Signature revision is unknown.');
    if(m.installed?.custom==null)reasons.push('Verify whether this signature is user-defined.');
    if(draft.enforcementMode!=='blocking')reasons.push('A blocking draft is required for a sandbox change.');
    if(m.source!=='device')reasons.push('Administrator reference. Recheck its applicability.');
    if(m.rule?.inPolicy!==true)reasons.push('Verify effective signature set membership.');
    if(report.mode!==original.enforcementMode||conflicting||ambiguous){
      state='unknown';advice='Resolve conflicting or indirect settings. Re-export the current policy.';
    }
    if(!blocksSource||!blocksDraft)reasons.push('Verify the attack signature violation block action in both policies.');
    const draftRule=current?flags(current):null;
    if(draftRule&&(draftRule.enabled===false||draftRule.staging===true||draftRule.block===false||draftRule.inPolicy===false))
      reasons.push('The draft has an explicit exception or staging setting.');
    if(initial&&!current)reasons.push('The original override is absent from the draft. Check inherited settings.');
    if(draft.template?.name!==original.template?.name)reasons.push('Template changed. Check membership and inherited defaults on the VE.');
    if(state==='configured'&&reasons.length)state='review';
    const changes={};
    const eligible=report.pending!==true&&['disabled','staging','monitor'].includes(state)&&m.rule?.inPolicy===true&&
      !ambiguous&&m.installed?.revision&&m.installed.custom===false&&draft.enforcementMode==='blocking'&&
      (!current||current.inPolicy!==false&&current.inPolicy!=='false');
    if(eligible){
      for(const [k,v] of Object.entries({enabled:true,performStaging:false,block:true})){
        if(current?.[k]!==v)changes[k]=v;
      }
    }
    const evidence={...m,state,advice,reasons,changes,draftRule};
    if(!maps.has(m.cve))maps.set(m.cve,[]);
    maps.get(m.cve).push(evidence);
  }
  return maps;
}
export function propose(doc,id){
  const index=overrideIndex(doc.policy);
  check(index&&signatureID(id)===id&&index.get(id)!==null&&doc.policy.enforcementMode==='blocking',
    'Open a blocking policy with unambiguous inline signature IDs.');
  return edit(doc,p=>{
    const rows=p.signatures??=[];
    let row=rows.find(x=>signatureID(x.signatureId)===id);
    if(!row){row={signatureId:Number(id)};rows.push(row)}
    check(row.inPolicy!=='false'&&row.inPolicy!==false,'Review signature membership first.');
    Object.assign(row,{enabled:true,performStaging:false,block:true});
  });
}
