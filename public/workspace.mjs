import {fields,violationNames} from './catalog.mjs';
import {check,methods,flags} from './policy.mjs';
import {ingest} from './import.mjs';
import {documentOf,parse,read,bytes,limit,pretty,object,list,primary,specAt,kind,accepts,atPath,changes,update,reorder,edit,inspect,bind,addSchemas} from './document.mjs';
import {seal,unseal,localDraft} from './checkpoint.mjs';

const caption=k=>String(k).replace(/-/g,' ').replace(/([a-z])([A-Z])/g,'$1 $2').replace(/^./,c=>c.toUpperCase())
  .replace(/\b(json|url|xml|api|http|csrf|ssrf|ip)\b/gi,s=>s.toUpperCase());
const labelOf=x=>String(x?.name??x?.fileName??x?.signatureId??x?.parameterName??x?.headerName??x?.metachar??x?.jsonValidationFile?.fileName??'').slice(0,130);
const group=v=>object(v)||Array.isArray(v);
const compact=x=>Array.isArray(x)?x.length+' entries':object(x)?Object.keys(x).length+' fields':String(JSON.stringify(x)??'—').slice(0,95);
function loadDoc(raw){
  check(bytes(raw)<=limit,'File exceeds 16 MiB.');
  if(!raw.trimStart().startsWith('<'))return documentOf(raw);
  const xml=ingest(raw,true);
  return {raw,xml,name:xml.name};
}
export function workspace({$,el,msg,tab,download,builder,metrics,changed}){
  const pane=$('workPane'),modal=$('workDialog'),body=$('dialogBody');
  let connection,original,doc,label='',mode='overview',path=[],past=[],future=[],alerts=[],diff=[],saved='',generation=0;
  const ui=(tag,cls,text='')=>{const n=el(tag,text);n.className=cls;return n};
  const guard=fn=>async()=>{try{msg('');await fn()}catch(e){msg(e.message,true)}};
  function button(text,fn,cls=''){
    const b=ui('button',cls,text);b.type='button';b.onclick=guard(fn);return b;
  }
  function field(parent,title,input){
    const l=el('label',title);l.append(input);parent.append(l);return input;
  }
  function input(parent,title,value='',type='text'){
    const f=el('input');f.type=type;f.value=value;f.autocomplete='off';return field(parent,title,f);
  }
  function select(parent,title,options,value){
    const s=el('select');
    for(const x of options)s.add(Array.isArray(x)?new Option(x[1],x[0]):new Option(x,x));
    if(value!==undefined)s.value=String(value);
    return field(parent,title,s);
  }
  function actions(parent,...nodes){const a=ui('div','actions');a.append(...nodes);parent.append(a);return a}
  function form(title,submit,save='Save changes'){
    body.replaceChildren();$('dialogTitle').textContent=title;$('dialogError').textContent='';
    $('applyWork').textContent=save;$('applyWork').disabled=false;
    const id=generation;
    $('workForm').onsubmit=async e=>{
      e.preventDefault();$('applyWork').disabled=true;$('cancelWork').disabled=true;
      try{
        check(id===generation,'The policy changed. Reopen the form.');
        await submit();
        modal.close();
      }catch(err){$('dialogError').textContent=err.message}
      finally{$('applyWork').disabled=false;$('cancelWork').disabled=false}
    };
    modal.showModal();
  }
  $('cancelWork').onclick=()=>modal.close();
  modal.oncancel=e=>{if($('applyWork').disabled)e.preventDefault()};
  modal.onclose=()=>{body.replaceChildren();$('workForm').onsubmit=null};
  function permit(){return !doc||saved===doc.raw||confirm('Discard unsaved workspace changes?')}
  function trim(stack){
    let total=0;
    for(let i=stack.length-1;i>=0;i--){
      total+=stack[i].length;
      if(total>24000000||stack.length-i>24){stack.splice(0,i+1);break}
    }
  }
  function refresh(){
    generation++;changed();
    alerts=doc.policy?inspect(doc.policy):[];
    diff=doc.policy?changes(original.root,doc.root):[];
    draw();
  }
  function open(raw,source,base=raw,ask=true,unsaved=false,origin=null){
    const next=loadDoc(raw),first=base===raw?next:loadDoc(base);
    check(!!next.xml===!!first.xml,'Original and candidate must have the same format.');
    if(ask&&!permit())return;
    connection=origin;original=first;doc=next;label=source;saved=unsaved?'':raw;past=[];future=[];
    path=[];mode='overview';$('sectionSearch').value='';
    refresh();tab('work',true);
  }
  function commit(next,where=mode,dest=path){
    if(next.raw!==doc.raw){past.push(doc.raw);trim(past);future=[];doc=next}
    mode=where;path=dest;refresh();
  }
  function history(from,to){
    if(!from.length)return;
    to.push(doc.raw);trim(to);doc=loadDoc(from.pop());mode='overview';path=[];refresh();
  }
  function go(to,dest=[]){
    mode=to;path=dest;draw();
  }
  function drill(dest){go('inspect',dest)}
  function pair(){
    check(doc?.policy,'Open a declarative JSON policy in Policy workspace or choose two files.');
    return [original.raw,doc.raw];
  }
  function replay(){
    pair();$('pair').value='draft';$('pair').dispatchEvent(new Event('input'));tab('lab');
  }
  function clear(){
    generation++;changed();connection=null;doc=original=null;label=saved='';past=[];future=[];diff=[];alerts=[];
    path=[];mode='overview';$('sectionSearch').value='';$('docFile').value='';
    if(modal.open)modal.close();draw();
  }
  async function localButtons(){
    const exists=await localDraft('exists');
    $('resumeLocal').hidden=$('forgetLocal').hidden=!exists;
  }
  localButtons().catch(()=>{});
  $('forgetLocal').onclick=guard(async()=>{
    if(!confirm('Delete the encrypted browser draft? This cannot be undone.'))return;
    await localDraft('remove');await localButtons();
  });
  $('resumeLocal').onclick=guard(()=>{
    const id=generation;
    form('Unlock saved draft',async()=>{
      const blob=await localDraft('read');
      check(blob,'No draft is saved on this browser.');
      const [base,current]=await unseal(blob,pass.value);
      check(id===generation,'The document changed. Try again.');
      open(current,'Encrypted browser draft',base);
    },'Unlock');
    const pass=input(body,'Passphrase','','password');
  });
  function save(local=false){
    const id=generation;
    form(local?'Save on this browser':'Save an encrypted snapshot',async()=>{
      check(pass.value===again.value,'Passphrases must match.');
      const data=await seal(original.raw,doc.raw,pass.value);
      check(id===generation,'The document changed.');
      if(local){
        if(await localDraft('exists'))check(confirm('Replace the encrypted draft saved on this browser?'),'Kept the previous draft.');
        check(id===generation,'The document changed.');
        await localDraft('save',data);await localButtons();
        check(id===generation,'The previous revision was saved.');
        msg('Encrypted draft saved. Choose Unlock saved draft on Start to resume.');
      }else download('policy-snapshot.iwaf',data,'application/octet-stream');
      saved=doc.raw;draw();
    },local?'Save draft':'Save snapshot');
    if(local)body.append(el('p','This browser profile shares one encrypted draft across accounts. Clearing site data deletes it. Keep a backup.'));
    body.append(el('p','Protects both policies with AES-GCM. Keep the passphrase in a password manager. Studio cannot recover it. Traffic and device credentials are excluded.'));
    const pass=input(body,'Passphrase · 14+ characters','','password'),again=input(body,'Repeat passphrase','','password');
  }
  function rawEdit(){
    form('Edit complete '+(doc.xml?'XML':'JSON')+' document',()=>{
      const result=loadDoc(area.value===initial?doc.raw:area.value);
      check(!!doc.xml===!!result.xml,'Use Open file to switch formats.');
      commit(result,'review',[]);
    },'Check and review');
    body.append(el('p','Advanced edit. Review changes against the original before downloading. Editing here may normalize line endings.'));
    const area=ui('textarea','code');area.rows=20;area.spellcheck=false;area.value=doc.raw;const initial=area.value;
    field(body,'Policy source',area);
  }
  function editValue(dest,isNew=false){
    const key=dest.at(-1),spec=specAt(dest),s=primary(spec),type=kind(spec);
    const old=isNew?undefined:atPath(doc.policy,dest);
    let get;
    form((isNew?'Add ':'Edit ')+(typeof key==='number'?caption(dest.at(-2))+' · '+(key+1):caption(key)),()=>{
      const value=get();
      check(value!==undefined,'Select a supported value.');
      check(accepts(spec,value),'Check the field type, allowed choices or numeric bounds.');
      const next=update(doc,dest,value);
      commit(next,'inspect',isNew&&group(value)?dest:dest.slice(0,-1));
    });
    if(type==='boolean'||s.choices){
      const choices=s.choices||[true,false];
      const f=select(body,'Value',choices.map(x=>[String(x),String(x)]),old);
      get=()=>choices.find(v=>String(v)===f.value);
    }else if(type==='string'&&!spec?.options&&(!old||typeof old==='string')){
      const f=el('textarea');f.rows=typeof old==='string'&&old.length>200?10:3;f.value=old??'';
      field(body,'Value',f);get=()=>f.value;
    }else{
      const f=ui('textarea','code');f.rows=type==='integer'?3:12;f.spellcheck=false;
      const seed=type==='array'?[]:type==='object'?Object.fromEntries((s.needs||[]).map(k=>[k,''])):null;
      f.value=pretty(isNew?seed:old);field(body,'JSON value',f);
      if(s.fields)body.append(el('p','Available fields include '+Object.keys(s.fields).slice(0,25).join(', ')+'.'));
      if(spec?.options)body.append(el('p','Accepted types include '+spec.options.map(x=>x.choices?x.choices.join(' / '):kind(x)).join(', ')+'.'));
      get=()=>parse(f.value);
    }
  }
  function section(k){
    if(Object.hasOwn(doc.policy,k))return drill([k]);
    if(kind(specAt([k]))==='array'){
      if(confirm('Add '+caption(k)+' as an empty list in this draft?'))commit(update(doc,[k],[]),'inspect',[k]);
    }
    else editValue([k],true);
  }
  function sections(){
    const box=$('sectionList');box.replaceChildren();
    if(!doc?.policy)return;
    const q=$('sectionSearch').value.toLowerCase();
    const names=[...new Set([...Object.keys(doc.policy),...Object.keys(fields)])];
    for(const k of names.filter(k=>(caption(k)+' '+k).toLowerCase().includes(q))){
      const present=Object.hasOwn(doc.policy,k);
      const b=button(caption(k),()=>section(k),'railLink');
      b.append(el('span',present?Array.isArray(doc.policy[k])?String(doc.policy[k].length):'•':'+'));
      b.setAttribute('aria-current',String(mode==='inspect'&&path[0]===k));box.append(b);
    }
  }
  function inspector(){
    const obj=atPath(doc.policy,path),array=Array.isArray(obj),s=primary(specAt(path));
    const crumbs=actions(pane,button('Policy',()=>drill([])));
    path.forEach((k,i)=>crumbs.append(button(typeof k==='number'?'#'+(k+1):caption(k),()=>drill(path.slice(0,i+1)))));
    pane.append(el('h2',labelOf(obj)||caption(path.at(-1)??'Policy fields')));
    if(!group(obj)){actions(pane,button('Edit value',()=>editValue(path)));return}
    const tools=actions(pane);
    if(array){
      if(path[0]==='json-profiles'&&path.length===1)tools.append(button('Create JSON profile',()=>profileForm(),'primary'));
      if(path.at(-1)==='violations')tools.append(button('Manage violations',()=>go('violations')));
      tools.append(button('Add entry',()=>editValue([...path,obj.length],true)));
    }else{
      if(path[0]==='json-profiles'&&path.length===2){
        tools.append(button('Edit profile',()=>profileForm(path[1]),'primary'),button('Attach schemas',()=>schemaForm(path[1])),button('Assign profile',()=>binding(obj.name)));
      }
      const available=Object.keys(s.fields||{}).filter(k=>!Object.hasOwn(obj,k));
      const choice=el('select');choice.setAttribute('aria-label','Available fields');
      for(const k of available)choice.add(new Option(caption(k),k));
      if(available.length)tools.append(choice,button('Add field',()=>editValue([...path,choice.value],true)));
    }
    if(path.length)tools.append(button('Edit as JSON',()=>editValue(path)));
    const filter=input(pane,'Search entries','','search'),box=ui('div','entries');pane.append(box);
    let page=0;
    function show(){
      const term=filter.value.toLowerCase();
      const keys=Object.keys(obj).map(k=>array?Number(k):k).filter(k=>!term||(k+' '+labelOf(obj[k])+' '+(group(obj[k])?'':compact(obj[k]))).toLowerCase().includes(term));
      box.replaceChildren();
      if(!keys.length)box.append(el('p','No entries to display.'));
      for(const k of keys.slice(page*20,page*20+20)){
        const x=obj[k],dest=[...path,k],row=ui('div','entity'),info=el('div');
        const title=array?'#'+(k+1)+'  '+(labelOf(x)||caption(path.at(-1))):caption(k);
        info.append(el('b',title),el('p',compact(x)+(x?.headerValue?' · '+x.headerValue:'')+(x?.contentProfile?.name?' → '+x.contentProfile.name:'')));
        row.append(info);
        const controls=actions(row);
        if(group(x))controls.append(button('Open',()=>drill(dest)));
        controls.append(button('Edit',()=>editValue(dest)));
        if(array){
          if(k>0)controls.append(button('↑',()=>commit(reorder(doc,dest,-1))));
          if(k+1<obj.length)controls.append(button('↓',()=>commit(reorder(doc,dest,1))));
        }
        if(path.length||k!=='name')controls.append(button('Remove',()=>{
          if(confirm('Remove '+title+' from the local draft?'))commit(update(doc,dest,null,true));
        }));
        box.append(row);
      }
      if(keys.length>20){
        const a=actions(box);
        if(page)a.append(button('Previous',()=>{page--;show()}));
        a.append(el('span','Page '+(page+1)+' of '+Math.ceil(keys.length/20)));
        if((page+1)*20<keys.length)a.append(button('Next',()=>{page++;show()}));
      }
    }
    filter.oninput=()=>{page=0;show()};show();
  }
  function profileForm(index){
    const p=doc.policy,profiles=list(p['json-profiles']),item=profiles[index]??{};
    const schema=item.hasValidationFiles||item.validationFiles?.length;
    const limits={maximumTotalLengthOfJSONData:'Total JSON length',maximumValueLength:'Value length',maximumStructureDepth:'Nesting depth',maximumArrayLength:'Array length'};
    const inputs={};
    form(index===undefined?'Create JSON profile':'Edit JSON profile',()=>{
      const n=name.value.trim();
      check(n&&n.length<=128&&!profiles.some((x,i)=>i!==index&&x?.name===n),'Use a unique profile name.');
      const next=edit(doc,policy=>{
        const a=policy['json-profiles']??=[];
        check(Array.isArray(a),'Resolve the external profile collection first.');
        const x=index===undefined?{name:n}:a[index];
        if(index===undefined)a.push(x);
        const attrs=x.defenseAttributes??={};
        for(const [k,f] of Object.entries(inputs)){
          const v=f.value.trim();
          if(!v)delete attrs[k];
          else{
            check(v==='any'||/^\d+$/.test(v)&&Number(v)<=2147483647,'Use an integer from 0 to 2147483647, any, or leave blank.');
            if(String(attrs[k])!==v)attrs[k]=v==='any'?v:Number(v);
          }
        }
        function setFlag(o,k,v){if(v==='')delete o[k];else o[k]=v==='true'}
        setFlag(attrs,'tolerateJSONParsingWarnings',warn.value);
        setFlag(x,'handleJsonValuesAsParameters',params.value);
        if(params.value==='false'&&mask.value!==initialMask){
          check(!list(x.sensitiveData).some(r=>!object(r)||Object.keys(r).length!==1||!r.parameterName),'Use the inspector for custom masking entries.');
          x.sensitiveData=[...new Set(mask.value.split('\n').map(v=>v.trim()).filter(Boolean))].map(parameterName=>({parameterName}));
        }
      });
      commit(next,'inspect',['json-profiles',index??profiles.length]);
    });
    const name=input(body,'Profile name',item.name||'');name.disabled=index!==undefined;
    body.append(el('p','Blank limits inherit device defaults. Use any for an explicit unrestricted limit.'));
    const grid=ui('div','two');body.append(grid);
    for(const [k,t] of Object.entries(limits))inputs[k]=input(grid,t,item.defenseAttributes?.[k]??'');
    const opts=[['','Inherit'],['true','Enabled'],['false','Disabled']];
    const params=select(grid,'Parse parameters',opts,schema?'false':item.handleJsonValuesAsParameters??'');
    params.disabled=!!schema;
    const warn=select(grid,'Tolerate parsing warnings',opts,item.defenseAttributes?.tolerateJSONParsingWarnings??'');
    const mask=el('textarea');mask.value=list(item.sensitiveData).map(r=>r?.parameterName).join('\n');
    const initialMask=mask.value;
    field(body,'Sensitive JSON fields · one per line',mask);
    const note=el('p');body.append(note);
    params.onchange=()=>{
      mask.parentElement.hidden=params.value!=='false';
      note.textContent=schema?'Attached schemas disable parameter parsing.':params.value==='false'?'Edit signature and metacharacter overrides in the profile inspector. Masking depends on successful parsing.':'Use policy parameters for masking when parsing is enabled. Existing overrides are retained.';
    };params.onchange();
  }
  function schemaForm(i){
    const id=generation;
    form('Attach JSON schemas',async()=>{
      check(main.files.length===1 && deps.files.length<32,'Choose a primary file and up to 31 dependencies.');
      const files=[main.files[0],...deps.files];
      check(files.reduce((n,f)=>n+f.size,0)<=2097152,'Combined schemas exceed 2 MiB.');
      const data=await Promise.all(files.map(async f=>({name:f.name,text:await read(f)})));
      check(generation===id,'Policy changed during import.');
      commit(addSchemas(doc,i,data));
    },'Validate links and attach');
    body.append(el('p','Replaces the schema list for this profile and disables Parse parameters. Only local file references and JSON pointers are resolved. Validate on BIG-IP before applying.'));
    const main=input(body,'Primary schema','','file'),deps=input(body,'Referenced files','','file');
    deps.multiple=true;main.accept=deps.accept='.json';
  }
  function binding(name){
    const names=list(doc.policy['json-profiles']).filter(x=>x?.name&&x.$action!=='delete').map(x=>x.name);
    check(names.length,'Create a JSON profile first.');
    form('Assign JSON profile',()=>{
      const target=type.value;
      commit(bind(doc,{profile:profile.value,target,name:entity.value.trim(),protocol:proto.value,method:verb.value,header:header.value.trim(),pattern:pattern.value}),'inspect',[target]);
    },'Assign to draft');
    const profile=select(body,'Profile',names,name);
    const type=select(body,'Assign to',[['urls','HTTP URL'],['parameters','Parameter'],['websocket-urls','WebSocket URL']]);
    const entity=input(body,'Path, wildcard or parameter name');
    const proto=select(body,'Protocol',['https','http']);
    const http=el('div');body.append(http);
    const verb=select(http,'Method',['*',...methods]),header=input(http,'Header name','Content-Type'),pattern=input(http,'Header value pattern','*json*');
    http.append(el('p','Header values are case sensitive. Reorder the content rules in the URL inspector.'));
    type.onchange=()=>{
      http.hidden=type.value!=='urls';proto.parentElement.hidden=type.value==='parameters';
      proto.replaceChildren();for(const k of type.value==='urls'?['https','http']:['wss','ws'])proto.add(new Option(k,k));
    };
  }
  function violations(){
    const rows=list(doc.policy['blocking-settings']?.violations);
    pane.append(el('h2','Blocking settings'),el('p','Select an action to change a local override. A dash means the value is inherited or absent. Confirm supported actions on your release.'));
    const search=input(pane,'Filter violations','','search'),box=el('div');pane.append(box);
    const map=new Map(rows.map((r,i)=>[r?.name,i]));
    const names=[...new Set([...map.keys(),...violationNames])].filter(k=>typeof k==='string');
    function drawRows(){
      box.replaceChildren();
      for(const name of names.filter(k=>k.toLowerCase().includes(search.value.toLowerCase())).slice(0,150)){
        const i=map.get(name),row=ui('div','entity'),controls=ui('div','actions');
        row.append(el('b',name),controls);box.append(row);
        for(const flag of flags){
          const value=rows[i]?.[flag];
          controls.append(button(caption(flag)+' '+(value===undefined?'—':value?'On':'Off'),()=>{
            const next=edit(doc,p=>{
              const settings=p['blocking-settings']??={};
              check(object(settings)&&!settings.$ref,'Inspect the referenced settings before editing.');
              const a=settings.violations??=[];
              check(Array.isArray(a)&&a.filter(x=>x?.name===name).length<=1,'Inspect the original violation entries first.');
              const r=i===undefined?{name}:a[i];
              if(i===undefined)a.push(r);
              if(value===false)delete r[flag];else r[flag]=value!==true;
              if(Object.keys(r).length===1)a.splice(a.indexOf(r),1);
            });
            const q=search.value,y=window.scrollY;commit(next);
            const f=pane.querySelector('input');f.value=q;f.oninput();window.scrollTo(0,y);
          },value===true?'activeFlag':''));
        }
      }
    }
    search.oninput=drawRows;drawRows();
  }
  function review(){
    pane.append(el('h2','Change review'));
    actions(pane,button('Compare another file',()=>{
      const f=el('input');f.type='file';f.accept='.json,.xml';
      f.onchange=guard(async()=>{
        const id=generation;
        const base=loadDoc(await read(f.files[0]));
        check(id===generation&&!!base.xml===!!doc.xml,'Use the same format and keep the policy open.');
        original=base;saved='';refresh();
      });
      f.click();
    }),button('Revert to original',()=>{if(confirm('Replace the draft with the comparison baseline?'))commit(original)}));
    if(doc.xml){
      pane.append(el('p',original.raw===doc.raw?'No XML changes.':'XML changed. Compare both sources below. XML semantic validation requires BIG-IP.'));
      for(const x of [original,doc])pane.append(ui('pre','sourceBox',x.raw));return;
    }
    pane.append(el('p',diff.length?(diff.length>500?'First 500 of more than 500':diff.length)+' differences by field and list position.':'No field changes.'));
    for(const r of diff.slice(0,500)){
      const node=ui('div','item');node.append(el('b',r.change+' · '+r.path.join(' / ')),el('p',compact(r.before)+' → '+compact(r.after)));pane.append(node);
    }
  }
  function overview(){
    if(doc.xml){
      pane.append(el('h2','XML policy'),el('p','Use the full source editor for any XML element. Studio checks document structure. Open a declarative JSON export for guided settings and traffic comparison.'));
      actions(pane,button('Edit XML source',rawEdit,'primary'),button('Review changes',()=>go('review')));
      pane.append(ui('pre','sourceBox',doc.raw));return;
    }
    pane.append(el('h2','JSON protection'));
    actions(pane,button('Create JSON profile',()=>profileForm(),'primary'),button('Assign profile',()=>binding()),button('Compare traffic',replay));
    const profiles=list(doc.policy['json-profiles']);
    if(!profiles.length)pane.append(el('p','Add a profile to configure limits, masking and schemas. Assign it to a URL, a parameter or a WebSocket.'));
    profiles.slice(0,10).forEach((x,i)=>{
      const row=ui('div','entity');row.append(el('b',labelOf(x)||'Profile '+(i+1)));pane.append(row);
      actions(row,button('Inspect',()=>drill(['json-profiles',i])),button('Attach schemas',()=>schemaForm(i)));
    });
    pane.append(el('hr'),el('h2','Review findings'),el('p','These checks cover declared fields and selected relationships. They cannot resolve template defaults or confirm enforcement on BIG-IP.'));
    if(!alerts.length)pane.append(ui('p','empty','No local issues detected. Confirm the effective policy in your lab.'));
    for(const r of alerts.slice(0,200)){
      let dest=r.path;
      while(dest.length&&(!Object.hasOwn(atPath(doc.policy,dest.slice(0,-1)),dest.at(-1))||!group(atPath(doc.policy,dest))))dest=dest.slice(0,-1);
      const row=ui('div','entity'),info=el('div');
      info.append(ui('b',r.level==='Check'?'bad':'warn',r.level+' · '+r.path.join(' / ')),el('p',r.text));
      row.append(info,button('Inspect',()=>drill(dest)));pane.append(row);
    }
    if(alerts.length>200)pane.append(el('p','Showing the first 200 findings.'));
  }
  function draw(){
    $('workTitle').textContent=doc?.policy?.name||doc?.name||'Policy workspace';
    $('workSource').textContent=doc?(doc.xml?'XML':'JSON')+' · '+label+(doc.raw===saved?'':' · Unsaved changes'):'Start with a draft or open an export.';
    $('workUndo').disabled=!past.length;$('workRedo').disabled=!future.length;
    for(const k of ['checkpoint','closeDoc','exportDoc'])$(k).disabled=!doc;
    const nav=$('workNav');nav.replaceChildren();pane.replaceChildren();
    $('sectionSearch').hidden=!doc?.policy;sections();
    if(!doc){
      $('workMetrics').replaceChildren();
      pane.append(el('h2','Start a policy'),el('p','Open a policy from BIG-IP, upload XML or declarative JSON, or start with your quick builder settings.'));
      actions(pane,button('Open policy',()=>$('docFile').click(),'primary'),button('Quick builder',()=>tab('editor')));return;
    }
    const p=doc.policy;
    metrics($('workMetrics'),p?[['HTTP URLs',list(p.urls).length],['Parameters',list(p.parameters).length],['JSON profiles',list(p['json-profiles']).length],['Findings',alerts.length>200?'200+':alerts.length],['Changes',diff.length>500?'500+':diff.length]]:[['Format','XML'],['Editable flags',doc.xml.fields.filter(f=>f.type==='bool').length],['Modified',doc.raw===original.raw?'No':'Yes']]);
    const tabs=[['overview','Overview'],...(p?[['inspect','All policy fields'],['violations','Blocking settings']]:[]),['review','Change review']];
    for(const [id,title] of tabs){
      const b=button(title,()=>go(id),'railLink');b.setAttribute('aria-current',String(mode===id));nav.append(b);
    }
    nav.append(button('Edit full source',rawEdit,'railLink'));
    if(p)nav.append(button('Replay traffic',replay,'railLink'));
    ({overview,inspect:inspector,review,violations})[mode]();
  }
  $('newDoc').onclick=$('toWorkspace').onclick=guard(()=>open(builder(),'Quick builder'));
  $('workUndo').onclick=guard(()=>history(past,future));$('workRedo').onclick=guard(()=>history(future,past));
  $('checkpoint').onclick=guard(save);
  $('sectionSearch').oninput=sections;
  $('openDoc').onclick=()=>$('docFile').click();
  $('closeDoc').onclick=()=>{if(permit())clear()};
  $('docFile').onchange=guard(async()=>{
    const f=$('docFile').files[0];$('docFile').value='';if(!f)return;
    const id=generation;
    if(f.name.toLowerCase().endsWith('.iwaf')){
      form('Open encrypted snapshot',async()=>{
        const [base,current]=await unseal(f,pass.value);
        check(id===generation,'Workspace changed. Reopen the snapshot.');
        open(current,'Encrypted snapshot',base);
      },'Unlock');
      const pass=input(body,'Passphrase','','password');
    }else{
      const txt=await read(f);check(id===generation,'Workspace changed. Choose the file again.');
      open(txt,f.name);
    }
  });
  $('exportDoc').onclick=guard(()=>{
    if(alerts.length&&!confirm('This draft has review findings. Download a local copy for review?'))return;
    const format=doc.xml?'xml':'json';
    download((doc.name||doc.policy.name).replace(/[^\w-]/g,'_').slice(0,100)+'-candidate.'+format,doc.raw,'application/'+format);
    saved=doc.raw;draw();
  });
  window.addEventListener('beforeunload',e=>{if(doc&&saved!==doc.raw){e.preventDefault();e.returnValue=true}});
  draw();
  return {open,clear,permit,pair,saveLocal:()=>save(true),commit,profileForm,binding,schemaForm,rawEdit,
    replaceRaw(raw){commit(loadDoc(raw),'overview',[])},
    state:()=>({original,doc,connection,label,alerts,diff,generation}),
    label:()=>doc?.policy?original.policy.name+' → '+doc.policy.name:'Open a JSON policy in Policy workspace or select two files.'};
}
