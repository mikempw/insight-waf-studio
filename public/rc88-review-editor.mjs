import data from './qualification-data.mjs';
import index from './rc88-mcpd-index.mjs';
import {boundRecovery,combinedConstraint} from './rollback-evidence.mjs';
import {serviceFixes,generateServiceFix,ltmAlternative} from './rc88-service-fixes.mjs';
import {moduleCases,moduleReview} from './rc88-module-draft.mjs';
import {settingsPanel,settingsRows} from './rc88-settings-draft.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
 b=>b.toString(16).padStart(2,'0')).join('');
const title=modules=>modules.toUpperCase().split(',').join(' + ');
export async function reviewOptions(){
 const modules=new Map(moduleCases().map(item=>[item.source,item]));
 const settings=new Map(settingsRows.map(item=>[item.id,item]));
 const services=new Map(await Promise.all(serviceFixes.map(async f=>
  [f.modules+'/'+await digest(generateServiceFix(f.index).original),f])));
 const entries=[];
 for(const [version,build,modulesAtCapture,hash,baseline,template,native,strict,rollback,findings,,i] of index.rows){
  if(native!=='ACCEPTED'||strict!=='REVIEW')continue;
  const row=data.rows[i],source=row.sources[0][1],profile=row.modules;
  const service=services.get(profile+'/'+hash),module=modules.get(source),setting=settings.get(source);
  if(data.engine!==index.engine||version!=='17.5.1.6'||build!=='0.0.25'||row.version!==version||
   row.build!==build||row.status!==native||row.verdict!==strict||profile!==modulesAtCapture||
   rollback!==false||row.rollback!==0||JSON.stringify(row.findings)!==JSON.stringify(findings)||
   baseline!==await digest(setting?row.platformExample.base:modeledBaseline(profile))||
   setting&&await digest(setting.change)!==hash||
   [service,module,setting].filter(Boolean).length!==1||!!module?.template!==template||
   (service||module||setting).modules!==profile)throw Error('Mismatched review source.');
  const group=service?'Service changes':setting?'Current settings':template?'Directory credentials':'Module dependencies';
  const label=(service?.label||setting?.name||module?.family)+' · '+title(profile)+' · '+source;
  entries.push({source,hash,row,profile,service,module,setting,group,label,template});
 }
 if(entries.length!==73||new Set(entries.map(r=>r.source)).size!==entries.length)
  throw Error('Review list incomplete.');
 return entries;
}

function element(type,value){
 const node=document.createElement(type);
 if(value!==undefined)node.textContent=value;
 return node;
}
function action(label,fn){
 const button=element('button',label);
 button.type='button';button.onclick=fn;return button;
}
function tmshExample(sample,inspect){
 const panel=element('details');
 panel.className='ltmRecoveryExample';
 const output=element('div');
 output.setAttribute('aria-live','polite');
 const run=action('Test TMSH alternative',async()=>{
  run.disabled=true;
  output.textContent='Checking the change and generating its inverse…';
  try{
   const {base,change,target}=sample;
   const tx=await inspect({mode:7,base,change,target,strict:true,network:''});
   if(tx.target_version!==target||tx.staged_count!==4||tx.baseline_objects!==1||
    !await boundRecovery(tx,base,change)||combinedConstraint(tx))throw Error();
   output.replaceChildren(element('p','Offline rollback restored the sample configuration. No device was changed.'),
    element('strong','Undo for this sample only'),element('pre',tx.generated_rollback.script));
  }catch{
   output.textContent='The undo could not be verified for this example. Keep the change blocked.';
  }finally{run.disabled=false}
 });
 panel.append(element('summary','Check an alternative TMSH batch'),
  element('p',sample.builtin?
   'This option uses /Common/https instead of creating a custom monitor. Check its timing and health criteria before using it. Creating and deleting the custom monitor in one transaction failed on both VEs (01020036).':
   'This example uses the proposed value above. Review the effect on traffic before adopting it.'),
  element('p','Tests the fixed sample against an empty LTM inventory. Your draft stays unchanged.'),
  element('pre',sample.change),run,output);
 return panel;
}

export async function mountReviews(root,{inspect,apply,pending}){
 const {pairedHistory}=await import('./rc88-paired.mjs');
 const entries=await reviewOptions();
 const label=element('label','Choose a configuration'),menu=element('select'),body=element('div');
 menu.id='vReviewChoice';label.append(menu);
 for(const group of ['Service changes','Module dependencies','Directory credentials','Current settings']){
  const options=element('optgroup'),items=entries.filter(e=>e.group===group);
  options.label=group+' ('+items.length+')';
  for(const entry of items)options.append(new Option(entry.label,entry.source));
  menu.append(options);
 }
 const drafts=new Map();
 function render(){
  const entry=entries.find(e=>e.source===menu.value);
  if(!entry)return;
  if(drafts.has(entry.source)){body.replaceChildren(drafts.get(entry.source));return}
  const {source,row,profile,service,setting}=entry;
  const view=element('div');
  drafts.set(source,view);body.replaceChildren(view);
  view.append(element('p','Original profile · '+title(profile)+' · TMOS '+row.version+' build '+row.build),
   element('p',entry.template?'Only a temporary LDAP template was tested.':'The lab accepted this declaration. The original recovery check is still open.'));
  const history=pairedHistory(entry.hash,row);
  if(history){
   const panel=element('details');
   panel.className='reviewPair';
   panel.append(element('summary','Both VE results · '+history.recordedAt.slice(0,10)));
   for(const r of history.results){
    const native=r.native.replaceAll('_',' ')+(r.codes.length?' ('+r.codes.join(', ')+')':'');
    panel.append(element('p',title(r.modules)+(r.originalProfile?' · original profile':' · different profile')+
     ' · '+(r.template?'temporary template':'declaration')+' · '+native+' · offline model '+r.strict));
   }
   panel.append(element('p','Validation only. A module may accept a declaration while inactive. These checks do not prove service behavior or live rollback.'));
   view.append(panel);
  }
  let inspectExample;
  const checked=async data=>{
   const {reviewInspector}=await import('./rc88-recovery-review.mjs');
   inspectExample??=reviewInspector(inspect,entry);
   return inspectExample(data);
  };
  if(setting){
   view.append(element('pre',setting.change),settingsPanel(row,checked));return;
  }
  const rehearsal=element('details');
  if(!entry.template){
   const outcome=element('p');
   outcome.setAttribute('aria-live','polite');
   const run=action('Rehearse example rollback',async()=>{
    run.disabled=true;
    outcome.textContent='Checking the complete inverse and each interrupted undo…';
    try{
     const {recoveryReview}=await import('./rc88-recovery-review.mjs');
     const result=await recoveryReview(source,inspect);
     outcome.textContent=result.message;
    }catch{
     outcome.textContent='Rollback rehearsal unavailable. Keep this change blocked.';
    }finally{run.disabled=false}
   });
   rehearsal.append(element('summary','Compare rollback for the two examples'),
    element('p','Offline examples only. These checks cannot prove recovery on a device.'),run,outcome);
   view.append(rehearsal);
  }
  if(service){
   const sample=ltmAlternative(service.index);
   const example=sample?tmshExample(sample,inspect):null;
   const fields={},box=element('details'),notice=element('p');
   notice.setAttribute('role','status');
   box.append(element('summary','Customize the example'));
   for(const [key,name,value] of [['prefix','Name prefix','qa'],['first','First node','192.0.2.81'],
    ['second','Second node','192.0.2.82'],['vip','Virtual server','198.51.100.91']]){
    if(key!=='prefix'&&!generateServiceFix(service.index).original.includes(value))continue;
    const input=element('input'),field=element('label',name);
    fields[key]=input;input.defaultValue=value;input.autocomplete='off';input.oninput=()=>{
     rehearsal.hidden=Object.values(fields).some(field=>field.value!==field.defaultValue);
     if(example)example.hidden=rehearsal.hidden;
     notice.textContent='';pending();
    };
    field.append(input);box.append(field);
   }
   const load=async corrected=>{
    try{
     const draft=generateServiceFix(service.index,Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value])));
     await apply(profile,modeledBaseline(profile),corrected?draft.corrected:draft.original);
    }catch(e){notice.textContent=e.message}
   };
   view.append(element('p',service.reason),element('pre','Original  '+service.before+'\nProposed  '+service.after),
    element('p','The alternative changes behavior. Review the difference before using it.'),box,
    action('Check original',()=>load(false)),action('Check alternative',()=>load(true)),notice);
   if(example)view.append(example);
   return;
  }
  const result=element('div');
  result.setAttribute('aria-live','polite');
  const verify=action(entry.template?'Check credential recovery requirements':'Check provisioned alternative',async()=>{
   verify.disabled=true;result.replaceChildren(element('p','Checking locally…'));
   try{
    const draft=await moduleReview(source,checked);
    if(!draft)throw Error();
    const list=element('ul');
    for(const step of draft.required)list.append(element('li',step));
    result.replaceChildren(element('p',draft.message),list);
    if(draft.alternative){
     const {modules,base,change}=draft.alternative;
     result.append(action('Open '+title(modules)+' example',()=>apply(modules,base,change)));
    }
   }catch{result.replaceChildren(element('p','The local checks could not establish a safe example. Keep this input on hold.'))}
   finally{verify.disabled=false}
  });
  view.append(verify,result);
 }
 menu.onchange=render;
 root.replaceChildren(label,body);
 render();
}
