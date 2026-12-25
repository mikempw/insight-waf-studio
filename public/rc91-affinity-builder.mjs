// The RC.30 counters describe earlier modes. The archived command arrays
// are for reconstruction only and carry separate RC.91 transaction results.
import {affinityVectors} from './rc91-affinity-vectors.mjs';
import {dualUndo} from './rc91-http-vectors.mjs';
import {labBase} from './rc91-tmsh.mjs';

const binding='37c325e0ce36c0d00ed73c01c7c8a7e42da1bc72fccc9c2ffb8a41329eeac7f8';
const vectors=affinityVectors();
const examples=new Map(vectors.filter(row=>row.id==='source'||row.id==='fast').map(({id,commands})=>[
 id,Object.freeze({id,baseline:labBase,proposal:commands.join('\n'),undo:dualUndo.join('\n'),affinity:true})
]));
export function affinityDraft(id){
 return examples.get(id)??null;
}
async function hash(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function affinityLookup(draft,hashes){
 if(!draft||draft!==affinityDraft(draft.id))return null;
 const {default:data}=await import('./rc91-affinity-data.mjs');
 return replayLookup(draft,hashes,data,binding,'paired-affinity-reference',vectors);
}
// Both reconstructed catalogs have the same receipt format. A row can
// describe only an exact pair of command lists and its own historical mode.
export async function replayLookup(draft,hashes,data,expected,purpose,rows){
 if(hashes?.baseline!==await hash(draft.baseline)||hashes.proposal!==await hash(draft.proposal)||
   hashes.rollback!==await hash(draft.undo))return null;
 const encoded=JSON.stringify(data);
 if(await hash(encoded)!==expected)return null;
 const record=JSON.parse(encoded);
 if(record.purpose!==purpose||record.version!=='17.5.1.6'||record.build!=='0.0.25'||
   record.vectorDigest!==await hash(JSON.stringify(rows))||record.validationOnly!==true||
   record.unchanged!==true||record.status!=='HOLD'||record.deploymentEnabled!==false||
   record.rollbackVerified!==false||record.trafficVerified!==false||record.baselineVerified!==false||
   record.historicalBuildVerified!==false)return null;
 const history=record.history[draft.id];
 const combined=await hash(draft.proposal+'\n'+draft.undo);
 const first=record.rows[hashes.proposal],second=record.rows[combined];
 if(first?.[0]!==draft.id||second?.[0]!==draft.id+'-combined'||
    hashes.proposal!==history.forwardSha256||combined!==history.combinedSha256||hashes.rollback!==history.undoSha256||
    history.fixtureSha256!==await hash(JSON.stringify([draft.proposal.split('\n'),dualUndo])))return null;
 return {first,second,profiles:record.profiles,version:record.version,build:record.build,
  date:record.recordedAt.slice(0,10),history,repairs:await comparisons(record,rows)};
}

// Compare only after binding both entire batches to both VEs.
async function comparisons(record,rows){
 const controls=new Map();
 await Promise.all(rows.map(async({id,commands})=>{
  const row=record.rows[await hash(commands.join('\n'))];
  if(row?.[0]===id&&row[1]===commands.length&&row[4]?.length===2)
   controls.set(id,{id,commands,pair:row[4]});
 }));
 const options=[];
 for(const [id,{alternative,reason}] of Object.entries(record.repairs??{})){
  const before=controls.get(id),after=controls.get(alternative);
  if(!before?.pair.every(([kind,code])=>kind==='R'&&code)||!after?.pair.every(([kind])=>kind==='A')||
    !before.commands.slice(0,4).every((line,i)=>line===after.commands[i])||
    typeof reason!=='string'||!reason.trim())continue;
  options.push({id,reason,before,after});
 }
 return options;
}

const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
export function affinityTrace(section,id,after,members){
 const source=id==='source',affinity=after?.affinity;
 const known=members&&affinity?.status===(source?'SOURCE_PRIMARY':'FASTHTTP')&&
  affinity.native_verified===false&&affinity.traffic_verified===false&&affinity.persistence_verified===false&&
  affinity.source_role===(source?'PRIMARY':null)&&affinity.fasthttp===!source&&
  affinity.configured_profile===(source?'/Common/source_addr':'/Common/fasthttp')&&
  after.default_persistence===(source?'/Common/source_addr':null)&&after.fallback_persistence===null&&
  JSON.stringify(after.persistence)===JSON.stringify(source?['/Common/source_addr']:[])&&
  JSON.stringify(after.profiles)===JSON.stringify(source?['/Common/tcp','/Common/http']:['/Common/fasthttp']);
 section.id='vAffinityTrace';
 section.append(el('strong','Offline trace · Synthetic client'),
  el('p','198.18.77.4 → 198.18.77.3:80 · TCP on /Common/qa_client'));
 if(known){
  section.append(el('p','Before setup · No matching listener. After setup · qa_vip → qa_origin.'),
   el('p',source?'TCP + HTTP · Default persistence /Common/source_addr':'FastHTTP · No persistence profile attached'),
   el('p',source?'Clients sharing an address may share persistence. The effective mask is unknown.':
    'Without a persistence profile, this example has no configured source address affinity.'),
   el('p','Candidates if healthy · A and B. No outage is simulated.'),
   el('p',members.map((m,i)=>(i?'B':'A')+' · '+m.address+':'+m.port).join(' / ')));
 }else section.append(el('p','The service trace is unresolved. No member comparison is available.'));
 section.append(el('p','No packets were sent. The model cannot identify a persistence record, select a backend or predict reply counts.'));
 return Boolean(known);
}
export function affinityHistory(id,history,table,modeled){
 const section=el('section'),source=id==='source';
 section.id='vAffinityHistory';
 section.append(el('strong','RC.30 · '+(source?'Source address persistence':'FastHTTP')+' replies'),
  el('p','Earlier traffic sample only. The exact build, starting configuration and client addresses and ports were not recorded. The log has no proposal hash. These counts cannot verify the reconstructed commands.'));
 function sample(title,run){
  section.append(table(title+' · '+run.requests+' replies',['Client','A','B'],run.sources.map((counts,i)=>[i+1,...counts])));
 }
 if(source)sample('Initial run',history.initial);
 sample(source?'Repeat':'No persistence',history.sample);
 section.append(el('p',source?
  'Both initial clients reached A. The repeat logged '+history.sample.records+' persistence records. All 12 replies for each client came from one origin, with both origins represented.':
  'Each client received replies from both origins. These samples do not establish a distribution or a performance guarantee.'));
 if(modeled)section.append(el('p','The observed origins are among the configured candidates. Historical clients cannot be matched to the synthetic request.'));
 return section;
}

const family={fast:'FastHTTP',tcp:'TCP only',normal:'HTTP',udp:'UDP',source:'Source address'};
const variants={combined:'Setup and undo',source:'Source persistence','source-no':'Source marked nondefault',
 cookie:'Cookie persistence','cookie-source':'Cookie with source fallback',same:'Source primary and fallback',
 fallback:'Fallback only',reverse:'Source with cookie fallback',absent:'Missing persistence profile',
 two:'Two defaults',tcp:'With TCP profile',http:'With HTTP profile',udp:'UDP listener',
 fast:'With FastHTTP profile',client:'Client side',server:'Server side',implicit:'No explicit context',
 split:'Separate client and server contexts'};
function title(id){
 const [group,...parts]=id.split('-');
 return (family[group]??group)+' · '+(variants[parts.join('-')]??id);
}
function difference(a,b){
 // Render the exact command text, emphasizing the changed instruction span.
 const left=a.split(/(\s+)/),right=b.split(/(\s+)/);
 let start=0,end=0;
 while(start<left.length&&left[start]===right[start])start++;
 while(end<Math.min(left.length,right.length)-start&&left.at(-1-end)===right.at(-1-end))end++;
 const node=el('pre',left.slice(0,start).join(''));
 const changed=left.slice(start,left.length-end).join('');
 if(changed)node.append(el('mark',changed));
 node.append(left.slice(left.length-end).join(''));
 return node;
}

export function affinityComparisons(record,id,table,prefix='vAffinity',name=title){
 const root=el('details'),label=el('label','Rejected combination'),select=el('select'),result=el('div');
 root.id=prefix+'Comparisons';
 select.id=prefix+'Control';
 for(const option of record.repairs)select.add(new Option(name(option.id),option.id));
 if(record.repairs.some(r=>r.id===id+'-combined'))select.value=id+'-combined';
 label.append(select);
 result.setAttribute('aria-live','polite');
 root.append(el('summary','Compare '+record.repairs.length+' rejected transactions with accepted alternatives'),
  el('p','Choose a separate RC.91 command check. The comparison highlights changes and leaves your editor unchanged.'),label,result);
 function render(){
  result.replaceChildren();
  const row=record.repairs.find(r=>r.id===select.value);
  if(!row)return;
  const {before,after,reason}=row;
  let skip=0;
  while(skip<Math.min(before.commands.length,after.commands.length)-1&&before.commands[skip]===after.commands[skip])skip++;
  const old=before.commands.slice(skip).join('\n'),next=after.commands.slice(skip).join('\n');
  const failed=difference(old,next),alternative=difference(next,old);
  failed.id=prefix+'Rejected';
  alternative.id=prefix+'Alternative';
  const advice=el('p',reason);
  advice.id=prefix+'Advice';
  result.append(table('Validation only · Both batches discarded',
   ['Batch',...record.profiles.map(profile=>profile.toUpperCase().replace(',',' + '))],
   [['Rejected',...before.pair.map(([,code])=>code)],['Alternative',...after.pair.map(()=> 'Accepted')]]),
   advice,el('p','The first '+skip+' commands match. Both excerpts start at command '+(skip+1)+'.'),
   el('strong','Rejected · '+before.commands.length+' commands'),failed,
   el('strong','Accepted alternative · '+after.commands.length+' commands'),alternative,
   el('p','Confirm the intended behavior. These comparisons cannot verify traffic or a separate rollback.'));
 }
 select.onchange=render;
 render();
 return root;
}
