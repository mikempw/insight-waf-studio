import {check,templates,methods,defaults,compile,protections} from './policy.mjs';
import {edit,bind,object,list,pretty,read,documentOf} from './document.mjs';
import {rulesPanel} from './entities.mjs';
import {samplePolicy} from './traffic.mjs';
import {ingest} from './import.mjs';
import {creationDraft,creationSteps} from './creation-draft.mjs';

// The workspace owns both policy versions. Wizard screens never reduce an
// imported document to the quick builder's schema.
const steps={start:'Start',basics:'Basics',protect:'Protection',test:'Test',review:'Review'};
const nameOf=doc=>doc?.policy?.name||doc?.name;
const modeOf=doc=>doc?.policy?.enforcementMode??doc?.xml?.fields.find(f=>f.type==='mode')?.value;
const describe=v=>v==='blocking'?'Blocking':v==='transparent'?'Transparent':'Inherited or unspecified';

// The template controls policy creation on BIG-IP. Preview only the exact
// document edit and which settings require verification on the target.
const titleOf=t=>Object.hasOwn(templates,t)?templates[t]:t||'Unspecified';
const canChange=p=>p&&!Object.hasOwn(p,'$ref')&&(!Object.hasOwn(p,'template')||
  (object(p.template)&&!['$ref','$action','link','fileReference','importUrl'].some(k=>Object.hasOwn(p.template,k))&&
    (!Object.hasOwn(p.template,'name')||typeof p.template.name==='string')));
const templateOf=p=>canChange(p)?p.template?.name:undefined;
const displayTemplate=p=>canChange(p)?titleOf(templateOf(p)):'Review source';
const targetAdvice={
  POLICY_TEMPLATE_RAPID_DEPLOYMENT:'Check which violations still block and which only raise alarms.',
  POLICY_TEMPLATE_FUNDAMENTAL:'Check URL and parameter learning, signature staging and violation flags.',
  POLICY_TEMPLATE_COMPREHENSIVE:'Check for additional violations and false positives on normal requests.'
};

export function templatePreview(doc,target){
  const p=doc.policy;
  check(canChange(p),'Open a declarative JSON policy with an inline template.');
  check(typeof target==='string'&&Object.hasOwn(templates,target)&&target!==templateOf(p),'Choose a different template.');
  const candidate=edit(doc,x=>{(x.template??={}).name=target});
  const rows=[];
  const violations=p['blocking-settings']?.violations;
  const declared=x=>object(x)&&x.$action!=='delete'&&!Object.hasOwn(x,'$ref');
  for(const [label,items] of [['HTTP URLs',p.urls],['Parameters',p.parameters],['JSON profiles',p['json-profiles']],
    ['Methods',p.methods],['Signature sets',p['signature-sets']],['Violations',violations]]){
    let value='Not specified';
    if(Array.isArray(items)){
      const entries=items.filter(declared);
      value=entries.length+' declared';
      if(items===violations){
        const on=entries.filter(x=>x.block===true).length;
        const off=entries.filter(x=>x.block===false).length;
        rows.push([label,value]);
        value=on+' on · '+off+' off · '+(entries.length-on-off)+' unspecified';
        rows.push(['Block flags',value]);continue;
      }
    }else if(items!==undefined)value='Unresolved';
    rows.push([label,value]);
  }
  return {candidate,rows,before:displayTemplate(p),after:templates[target],
    field:(doc.root===p?'':'policy.')+'template.name',adds:!Object.hasOwn(p.template??{},'name')};
}

export function wizard({$,el,api,creation,devices,revisions,signedIn,updating,work,traffic,live,show,secured,msg,invalidate,staging,required}){
  let placeholder=-1,destination=null,creationDialog=null;
  let active=true,screen='start',origin='',pending='',apply=null,dirty=false,initializing=false;
  const pane=$('guideBody'),footer=$('guideActions');
  const ui=(tag,cls,text='')=>{const n=el(tag,text);n.className=cls;return n};
  const guard=fn=>async()=>{
    msg('');
    try{await fn()}catch(e){msg(e.message,true)}
  };
  function button(title,fn,cls=''){
    const b=ui('button',cls,title);b.type='button';b.onclick=guard(fn);return b;
  }
  function field(parent,title,input){
    const l=el('label',title);l.append(input);parent.append(l);return input;
  }
  function card(title,help){
    const c=ui('div','panel guideCard');
    if(title)c.append(el('h2',title));
    if(help)c.append(el('p',help));
    pane.append(c);return c;
  }
  function line(parent,title,detail,...buttons){
    const row=ui('div','guideLine'),copy=el('div');copy.append(el('b',title));
    if(detail)copy.append(el('p',detail));
    row.append(copy);
    if(buttons.length){const controls=ui('div','actions');controls.append(...buttons);row.append(controls)}
    parent.append(row);return row;
  }
  function fold(parent,title){
    const f=el('details');f.append(el('summary',title));parent.append(f);return f;
  }
  const recovery=creationDraft();
  let recording=false,restoring=null,targetId='',captureProtection=null;
  const isNew=()=>origin==='create'||origin==='new';
  function clearDraft(){
    recording=false;targetId='';recovery.clear();
    $('draftStatus').hidden=true;$('resumeCreation').hidden=true;
  }
  function draftStatus(){
    const note=$('draftStatus');
    note.hidden=!recording||!['basics','protect','review'].includes(screen);
    note.className=recovery.warning?'warn':'';
    note.textContent=recovery.warning||'Autosaved in this tab. Save an encrypted copy at Review before closing.';
  }
  function saveDraft(step,extra={}){
    if(!recording||!isNew())return;
    const {doc,original}=work.state();
    if(!doc&&!extra.form)return;
    recovery.save({step,target:targetId,name:extra.form?.name??doc?.policy?.name??'',
      raw:doc?.raw,original:recovery.current?.original||original?.raw,endpoint:recovery.current?.endpoint??'',...extra});
    draftStatus();
  }
  function resumePanel(){
    const panel=$('resumeCreation'),draft=recovery.current;
    panel.replaceChildren();panel.hidden=!['start','device'].includes(screen)||!draft&&!recovery.warning;
    if(panel.hidden)return;
    if(!draft){panel.append(el('p',recovery.warning));return}
    const copy=el('div'),actions=ui('div','actions');
    copy.append(el('small','UNFINISHED POLICY'),el('b',draft.name.trim()||'Untitled policy'),
      el('p',creationSteps[draft.step]+' · '+(recovery.warning?'In memory only':'Saved in this tab at '+new Date(draft.time).toLocaleTimeString([], {hour:'numeric',minute:'2-digit'}))));
    const resume=button('Resume policy creation',async()=>{
      if(!recording&&!work.permit())return;
      resume.disabled=true;
      resume.textContent='Restoring draft…';
      try{
        let device=null;
        if(draft.target&&signedIn()){
          try{device=await devices.lookupDraftTarget(draft.target)}catch{}
        }
        if(draft!==recovery.current||!resume.isConnected||!active)return;
        destination=device||null;targetId=draft.target;recording=true;
        traffic.clear();invalidate();
        if(draft.raw){
          pending='new';restoring=draft;
          try{work.open(draft.raw,'New policy',draft.original,false,true)}
          finally{restoring=null;pending=''}
        }else{
          origin='create';work.clear();go('basics');
        }
        if(targetId&&!destination?.connected)msg('Your draft is ready. Reconnect to the saved BIG-IP at Review before deploying.');
      }finally{resume.disabled=false;resume.textContent='Resume policy creation'}
    },'primary');
    actions.append(resume,button('Discard draft',()=>{
      if(!confirm('Discard this unfinished policy and its recovery copy in this tab?'))return;
      if(recording){destination=null;origin=pending='';work.clear();traffic.clear();invalidate()}
      clearDraft();go(screen);
    }));
    panel.append(copy,actions);
  }
  function heading(title,help){
    $('stepTitle').textContent=title;$('stepHelp').textContent=help;
  }
  function nav(back,next,title){
    if(back)footer.append(button('← Back',back));
    footer.append(ui('span','spacer'));
    if(next)footer.append(button(title+'  →',next,'primary'));
  }
  function use(next){
    if(next.raw!==work.state().doc?.raw){
      initializing=true;
      try{work.commit(next,'overview',[])}finally{initializing=false}
    }
    dirty=false;
  }
  function discard(){
    return !dirty||confirm('Leave this step without saving the changes on this screen?');
  }
  function openNew(raw,from,base=raw){
    if(!work.permit())return false;
    pending=from;
    try{work.open(raw,from==='example'?'Example · Orders':'New policy',base,false)}
    finally{pending=''}
    return true;
  }
  function progress(){
    const {doc}=work.state();
    const creating=isNew();
    const first=['start','device','compare'].includes(screen);
    const showTest=first?screen==='compare':!doc?.xml&&!creating;
    const keys=Object.keys(steps).filter(k=>showTest||k!=='test');
    const onReview=['stage','target'].includes(screen)||(creating&&screen==='test');
    const current=first?'start':onReview?'review':screen;
    const index=keys.indexOf(current);
    $('stepLabel').textContent='STEP '+(index+1)+' OF '+keys.length+(screen==='stage'?'  /  OPTIONAL STAGING':origin==='example'&&index?'  /  EXAMPLE POLICY':'');
    if(creating&&screen==='test')$('stepLabel').textContent='OPTIONAL LOCAL TEST';
    const list=$('progress');list.replaceChildren();
    for(const [i,key] of keys.entries()){
      const li=ui('li',i<index?'complete':i===index?'current':'');
      const b=button('',()=>{
        if(key==='start'){if(recording||discard())go(key);return}
        apply?.(key==='basics');go(key);
      });
      b.disabled=i>=index;
      if(i===index)b.setAttribute('aria-current','step');
      b.append(el('span',i<index?'✓':String(i+1)),el('b',steps[key]));
      li.append(b);list.append(li);
    }
  }
  function start(){
    heading('What would you like to do?','Verify a BIG-IP transaction offline, edit a WAF policy or compare traffic.');
    $('welcome').hidden=false;
    const {doc}=work.state();
    if(doc&&!isNew())line(card('Continue working'),nameOf(doc),origin==='example'?'Example draft':'Current draft in this tab',button('Resume draft',()=>go('basics')));
  }
  function changeTemplate(doc,onApply){
    const dialog=ui('dialog','templateDialog'),id=work.state().generation;
    dialog.setAttribute('aria-labelledby','templateTitle');
    const title=el('h2','Change template');title.id='templateTitle';
    dialog.append(title);
    const current=templateOf(doc.policy);
    const intro=el('p','Current template · '+displayTemplate(doc.policy));dialog.append(intro);
    const target=field(dialog,'New base template',el('select'));
    target.add(new Option('Choose a template…',''));
    for(const [key,label] of Object.entries(templates))if(key!==current)target.add(new Option(label,key));
    const preview=ui('div','templateImpact');
    preview.setAttribute('aria-live','polite');
    const error=ui('p','bad');error.setAttribute('role','alert');
    const actions=ui('div','actions');
    let result;
    const confirm=button('Apply to draft',()=>{
      if(!result||work.state().generation!==id||work.state().doc!==doc){
        error.textContent='The draft changed. Close and reopen this preview.';return;
      }
      onApply(result.candidate);
      dialog.close();
    },'primary');
    confirm.disabled=true;
    actions.append(button('Cancel',()=>dialog.close()),confirm);
    dialog.append(preview,error,actions);
    target.onchange=()=>{
      result=null;confirm.disabled=true;error.textContent='';preview.replaceChildren();
      intro.hidden=!!target.value;
      if(!target.value)return;
      try{
        result=templatePreview(doc,target.value);
        const {before,after,rows,field,adds}=result;
        preview.append(el('h3','Impact preview'),ui('div','templateDelta',before+' → '+after),
          el('p',(adds?'Adds ':'Changes ')+field+' only. All other declared values stay in the draft.'));
        const table=ui('dl','templateCounts');
        for(const [label,summary] of rows)table.append(el('dt',label),el('dd',summary));
        const missing=rows.filter(([,v])=>v==='Not specified'||v==='Unresolved').map(([k])=>k);
        const risk=missing.length?'Check inherited defaults for '+missing.join(', ')+'.':'Omitted rules may inherit new defaults.';
        preview.append(table,el('p','Counts cover inline entries only. Block flags are subject to enforcement mode.'),
          el('b','Verify on BIG-IP'),el('p',risk+' '+targetAdvice[target.value]+' Local replay excludes inherited defaults.'));
        confirm.disabled=false;
      }catch(e){error.textContent=e.message}
    };
    dialog.onclose=()=>dialog.remove();
    document.body.append(dialog);dialog.showModal();
  }

  function basics(){
    const state=work.state(),{label}=state;
    let doc=state.doc;
    const p=doc?.policy,xml=doc?.xml;
    const fresh=origin==='create'&&!doc;
    const initial=fresh?defaults():null;
    const saved=recording?recovery.current?.form:null;
    const name0=saved?.name??(fresh?'':nameOf(doc));
    heading(fresh?'Set up your policy':'Check the policy settings',fresh?'Start in Transparent mode to monitor requests before blocking them.':'You’re working on a copy. Your original policy stays unchanged.');
    const panel=card('Policy details');
    if(destination)panel.append(ui('p','fileOrigin','Inactive policy for '+destination.name+' · '+destination.host+' · /Common'));
    else if(fresh)panel.append(el('p','You can download your policy or connect to a BIG-IP at Review. No virtual server is required.'));
    if(!fresh)panel.append(ui('p','fileOrigin',(xml?'XML':'JSON')+'   /   '+label));
    const grid=ui('div','two');panel.append(grid);
    const name=field(grid,'Policy name',el('input'));name.value=name0;name.placeholder='customer-portal';name.autocomplete='off';
    name.readOnly=!!p?.fullPath||!!xml;name.maxLength=48;
    if(name.readOnly)name.title='Kept unchanged to preserve policy references';
    const template=fresh?initial.template:templateOf(p);
    const editableTemplate=fresh||(['new','example'].includes(origin)&&Object.hasOwn(templates,template));
    let templateField;
    if(editableTemplate){
      templateField=field(grid,'Base template',el('select'));
      for(const [v,t] of Object.entries(templates))templateField.add(new Option(t,v));
      templateField.value=saved?.template??template;
      if(origin==='example')panel.append(el('p','Try another template in this example. Local replay compares explicit rules only.'));
    }else{
      const group=ui('div','templateSummary'),row=ui('div','templateRow');
      const value=el('b',xml?'XML export':displayTemplate(p));
      value.setAttribute('aria-live','polite');
      row.append(value);group.append(el('span','Base template'),row);grid.append(group);
      if(canChange(p)){
        const note=ui('p','templateNote','Preview the impact before changing the template.');
        note.setAttribute('role','status');
        row.append(button('Change template',()=>changeTemplate(doc,next=>{
          // Commit just the confirmed template. Name and mode stay in the form.
          const hasEdits=dirty;
          use(next);doc=work.state().doc;dirty=hasEdits;
          value.textContent=displayTemplate(doc.policy);
          note.textContent='Applied to this draft only. Verify inherited settings on BIG-IP.';
        })));
        panel.append(note);
      }else panel.append(el('p',xml?
        'To change templates, open a declarative JSON export from BIG-IP. Studio preserves your XML as imported.':
        'This template uses a reference or unsupported format. Open a resolved JSON export to change it.'));
    }
    const old=fresh?'transparent':modeOf(doc);
    let selected=saved?.mode??old;
    if(!xml||old){
      const modes=el('fieldset');modes.append(el('legend','Enforcement mode'));
      const choices=ui('div','two modes');modes.append(choices);
      const options=[['transparent','Transparent','Monitor requests without blocking.'],['blocking','Blocking','Enforce configured blocking rules.']];
      if(!['transparent','blocking'].includes(old))options.unshift([old,'Keep existing','Leave the original mode unchanged.']);
      for(const [key,title,help] of options){
        const l=el('label'),radio=el('input');radio.type='radio';radio.name='wizardMode';radio.checked=selected===key;radio.value=key||'inherit';
        radio.onchange=()=>{selected=key};
        l.append(radio,title,el('span',help));choices.append(l);
      }
      panel.append(modes);
    }else panel.append(el('p','No editable enforcement mode was found. The original XML settings will be preserved.'));
    if(origin==='new')panel.append(el('p','To revise individual methods or existing paths, open Advanced tools and select All policy fields.'));
    if(!fresh&&name.readOnly)panel.append(el('p','Studio keeps the original name to preserve policy references.'));
    let paths,verbs;
    if(fresh){
      const scope=fold(panel,'Optional · Methods and HTTPS paths');
      const controls=ui('div','actions');scope.append(controls);
      verbs=methods.map(m=>{
        const input=el('input');input.type='checkbox';input.value=m;
        input.disabled=initial.methods.includes(m);input.checked=input.disabled||!!saved?.methods.includes(m);
        const label=el('label');label.append(input,m);controls.append(label);return input;
      });
      paths=field(scope,'Explicit paths, one per line',el('textarea'));paths.rows=3;paths.placeholder='/orders';
      paths.value=saved?.paths||'';
      scope.open=!!paths.value||!!verbs.some(v=>v.checked&&!v.disabled);
      scope.append(el('p','These extend the template. Add JSON endpoints in the next step.'));
    }
    let captureForm;
    if(recording){
      captureForm=()=>saveDraft('basics',{form:{name:name.value,template:templateField?.value||template,
        mode:selected,methods:verbs?.filter(v=>v.checked).map(v=>v.value)||[],paths:paths?.value||''}});
      if(fresh)captureForm();
    }
    panel.oninput=panel.onchange=()=>{dirty=true;captureForm?.()};
    apply=()=>{
      const n=name.value.trim();
      if(fresh){
        initial.name=n;initial.template=templateField.value;initial.mode=selected;
        initial.paths=paths.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
        initial.methods=verbs.filter(v=>v.checked).map(v=>v.value);
        const raw=pretty(compile(initial));dirty=false;pending='new';
        work.open(raw,'New policy',raw,false,true);return;
      }
      if(n!==nameOf(doc))check(/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(n),'Start with a letter and use up to 48 letters, digits, dashes or underscores.');
      const changeTemplate=editableTemplate&&templateField.value!==template;
      if(xml&&selected!==old){
        const x=ingest(doc.raw,true);x.fields.find(f=>f.type==='mode').value=selected;
        replaceXML(x);
      }else if(p&&(selected!==old||n!==nameOf(doc)||changeTemplate)){
        use(edit(doc,policy=>{
          if(n!==nameOf(doc))policy.name=n;
          if(selected!==old)policy.enforcementMode=selected;
          if(changeTemplate)policy.template.name=templateField.value;
        }));
      }
      dirty=false;
    };
    nav(()=>{if(recording||discard())go(destination&&signedIn()?'device':'start')},()=>{apply();if(!fresh)go('protect')},'Choose protection');
  }
  function replaceXML(x){
    initializing=true;
    try{work.replaceRaw(x.output());dirty=false}finally{initializing=false}
  }
  function flagTable(panel,doc){
    const rows=doc.xml?ingest(doc.raw,true):null;
    const flags=['learn','alarm','block'];
    const changes=new Map();
    const entries=[];
    if(rows){
      const groups=new Map();
      for(const f of rows.fields.filter(f=>f.type==='bool')){
        const pos=f.label.lastIndexOf(' · ');
        const key=f.label.slice(0,pos),flag=f.label.slice(pos+3);
        if(!groups.has(key))groups.set(key,{});
        groups.get(key)[flag]=f;
      }
      for(const [name,g] of groups)entries.push({name,values:g});
    }else list(doc.policy['blocking-settings']?.violations).forEach((r,i)=>{
      if(object(r)&&flags.some(k=>typeof r[k]==='boolean'))entries.push({name:protections[r.name]||r.name||'Violation '+(i+1),values:r,i});
    });
    if(!entries.length){panel.append(el('p','No explicit violation flags are present. Advanced tools can edit the full source.'));return}
    const table=el('table'),head=el('tr'),body=el('tbody');
    for(const t of ['Violation','Learn','Alarm','Block'])head.append(el('th',t));
    table.append(head,body);
    const filter=field(panel,'Filter violations',el('input'));filter.type='search';filter.placeholder='Search by name';
    panel.append(table);
    const info=el('p');panel.append(info);
    function render(){
      body.replaceChildren();
      const matching=entries.filter(r=>String(r.name).toLowerCase().includes(filter.value.toLowerCase()));
      info.textContent='Showing '+Math.min(20,matching.length)+' of '+matching.length+'. A dash means this flag is absent.';
      for(const r of matching.slice(0,20)){
        const tr=el('tr');tr.append(el('td',r.name));
        for(const key of flags){
          const td=el('td'),cell=r.values[key],old=rows?cell?.value:cell;
          if(typeof old==='boolean'){
            const b=el('input');b.type='checkbox';b.checked=changes.get(r)?.[key]??old;
            b.setAttribute('aria-label',r.name+' '+key);
            b.onchange=()=>{
              const v=changes.get(r)||{};
              if(b.checked===old)delete v[key];else v[key]=b.checked;
              if(Object.keys(v).length)changes.set(r,v);else changes.delete(r);
              dirty=!!changes.size;captureProtection?.();
            };
            td.append(b);
          }else td.textContent='—';
          tr.append(td);
        }
        body.append(tr);
      }
    }
    filter.oninput=render;render();
    const withFlags=()=>changes.size?edit(work.state().doc,p=>{
      for(const [r,edits] of changes)Object.assign(p['blocking-settings'].violations[r.i],edits);
    }):work.state().doc;
    apply=()=>{
      if(!changes.size)return;
      if(rows){
        for(const [r,edits] of changes)for(const [key,v] of Object.entries(edits))r.values[key].value=v;
        replaceXML(rows);
      }else use(withFlags());
      changes.clear();
    };
    return withFlags;
  }
  let reopenGroup;
  function protection(){
    const {doc}=work.state(),p=doc.policy;
    heading('What should the policy check?',nameOf(doc)+' · '+describe(modeOf(doc))+'. Keep the current settings or adjust them here.');
    if(p){
      const profiles=list(p['json-profiles']);
      const advice=card('Recommended checks',p.enforcementMode==='blocking'?
        'Review new block flags with representative traffic before staging. Include legitimate uploads and expected violations.':
        'Review alarms in Transparent mode before enabling blocking. Compare the draft with known good and expected blocked requests.');
      advice.append(button('Review CVE coverage',()=>{apply?.();$('cveOpen').click()}));
      if(!profiles.length)advice.append(el('p','For JSON APIs, assign a profile to each endpoint before relying on body checks.'));
      const c=card('JSON endpoints',origin==='example'?'The original Orders profile allowed 6 array items. The next step compares your draft against four example requests.':'For an API, enter the path that receives JSON. Skip this if your application doesn’t use JSON.');
      function run(fn){return ()=>{apply?.();fn()}}
      for(const [i,x] of profiles.entries()){
        if(typeof x?.name!=='string'||x.$action==='delete')continue;
        const paths=list(p.urls).filter(u=>list(u?.urlContentProfiles).some(r=>r?.type==='json'&&r.contentProfile?.name===x.name));
        const where=paths.slice(0,3).map(u=>u.name).join(', ')+(paths.length>3?' and '+(paths.length-3)+' more':'');
        line(c,x.name,(where||'No HTTP path assigned')+(x.validationFiles?.length?' · Schema attached':''),
          button('Edit limits',run(()=>work.profileForm(i))),button('Assign',run(()=>work.binding(x.name))),button('Schema',run(()=>work.schemaForm(i))));
      }
      const pathEl=el('input');pathEl.type='text';pathEl.placeholder='/api/orders';pathEl.maxLength=512;pathEl.autocomplete='off';
      const add=ui('div','inlinePath');
      field(add,'New HTTPS path or wildcard',pathEl);
      let saveFlags;
      const addPath=()=>{
        const path=pathEl.value.trim();
        check(path&&path.startsWith('/')&&!/[\s#\\]/.test(path)&&!path.includes('://'),'Enter a path starting with / such as /api/orders.');
        saveFlags?.();
        const current=work.state().doc;
        const names=new Set(list(current.policy['json-profiles']).map(x=>x?.name));
        let i=1;while(names.has('API-JSON-'+i))i++;
        const name='API-JSON-'+i;
        const base=edit(current,x=>{
          const a=x['json-profiles']??=[];
          check(Array.isArray(a),'Use Advanced tools to review this referenced collection.');
          a.push({name,handleJsonValuesAsParameters:true,defenseAttributes:{tolerateJSONParsingWarnings:false}});
        });
        use(bind(base,{profile:name,target:'urls',protocol:'https',name:path}));
        saveDraft('protect',{endpoint:''});go('protect');
        msg('Added '+path+' to '+name+'. Review inherited limits before staging.');
      };
      add.append(button('Add endpoint',addPath));c.append(add);
      c.append(el('p','Studio creates a profile that parses parameters when Content-Type matches *json*. Limits inherit device defaults.'));
      pathEl.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();guard(addPath)()}};
      const extra=fold(c,'More profile options');
      const buttons=ui('div','actions');
      buttons.append(button('Create a profile',run(()=>work.profileForm())),button('Assign an existing profile',run(()=>work.binding())));
      extra.append(buttons,el('p','Assign profiles to HTTP URLs, parameters or WebSocket URLs. Use Advanced tools for other content types.'));
      const entities=fold(card('Request and signature rules'),'Edit headers, parameters, file types, cookies, URLs and signature actions');
      const selectGroup=rulesPanel({doc,panel:entities,button,field,el,beforeEdit:()=>{
        apply?.();return work.state().doc;
      },onSave:(next,key)=>{
        use(next);reopenGroup=key;go('protect');
      }});
      if(reopenGroup){
        selectGroup(reopenGroup);reopenGroup=null;entities.open=true;
        entities.scrollIntoView({block:'center'});
      }
      const flags=fold(card('Violation settings'),'Review learn, alarm and block flags');
      const withFlags=flagTable(flags,doc);
      saveFlags=apply;
      if(recording){
        pathEl.value=recovery.current?.endpoint||'';
        captureProtection=()=>saveDraft('protect',{raw:(withFlags?.()||doc).raw,endpoint:pathEl.value});
        captureProtection();
      }
      apply=(back=false)=>{check((recording&&back)||!pathEl.value.trim(),'Select Add endpoint to include the path, or clear it to continue.');saveFlags?.()};
      pathEl.oninput=()=>{dirty=true;captureProtection?.()};
    }else flagTable(card('XML violation settings','Only values present in the original XML are editable here.'),doc);
    const compare=p&&origin!=='new';
    nav(()=>{apply?.(true);go('basics')},()=>{apply?.();go(compare?'test':'review')},compare?'Test policy':'Review policy');
  }
  function test(){
    traffic.useDraft();
    const demo=origin==='example';
    const [a,b]=work.pair();
    live.enter(!demo&&!['new','pair'].includes(origin));
    heading(demo?'Test with saved traffic':'Test your policy',demo?'Run the four example requests against the original and your draft. You can also choose a sanitized capture.':
      a===b?'The draft and original are identical. You can check coverage now or go back and change a setting.':'Compare the original and draft on an isolated BIG-IP VE or use saved traffic for a local estimate.');
    const {doc,original}=work.state();
    if(origin==='new')heading('Optional local test','Compare your draft with its initial settings using saved traffic. This runs locally without a BIG-IP or controller.');
    if(templateOf(doc.policy)!==templateOf(original.policy)){
      $('stepHelp').textContent+=' The base template changed. Local replay excludes inherited defaults.';
    }
    $('practiceTraffic').hidden=!demo;
    $('runTraffic').classList.toggle('primary',!demo);
    $('practiceTraffic').classList.add('primary');
    nav(()=>{if(traffic.busy())traffic.clear();go('protect')},()=>{
      check(!traffic.busy(),'Wait for replay to finish or clear the traffic first.');
      go('review');
    },'Review policy');
    syncReplay();
  }
  function syncReplay(){
    if(!active||screen!=='test')return;
    const next=footer.lastElementChild;
    if(!next)return;
    next.disabled=traffic.busy();
    next.textContent=origin==='new'?'Return to review  →':traffic.report()||live.report()?'Review policy  →':'Skip test  →';
  }
  function review(){
    const {doc,original,diff,alerts,connection}=work.state();
    heading('Review and save','Download your draft or save an encrypted snapshot to continue later. No production policy has been activated.');
    if(doc.policy)line(card('Change verification'),'Check this draft with BIG-IP configuration','Use the current policy and optional TMSH commands. No device connection required.',button('Verify changes',()=>$('openVerify').click()));
    const creating=origin==='new'&&!!doc.policy;
    if(creating){
      heading('Review your new policy','Download the draft or deploy it inactive. No virtual server, pool or replay controller is needed.');
      creationCard(doc);
    }else if(connection&&doc.policy){
      const section=card('Update the connected policy',connection.host+' · '+nameOf(original));
      if(!updating())section.append(el('p','Updates require a Studio administrator and ALLOW_INACTIVE_UPDATE=yes. You can still download your draft.'));
      else if(live.active())section.append(el('p','Finish replay and verify cleanup before updating.'));
      else if(!diff.length)section.append(el('p','No changes to submit. View saved versions from Manage BIG-IP policies.'));
      else line(section,'Inactive policies only','Studio checks for attached virtual servers and saves the previous version before replacing it.',
        button('Preview update',()=>revisions.open(connection,doc),'primary'));
    }
    const panel=card(nameOf(doc));
    line(panel,'Enforcement mode',describe(modeOf(doc))+(modeOf(original)!==modeOf(doc)?' · Previously '+describe(modeOf(original)):''),button('Edit basics',()=>go('basics')));
    if(doc.policy){
      const was=displayTemplate(original.policy),now=displayTemplate(doc.policy);
      const changed=templateOf(original.policy)!==templateOf(doc.policy);
      line(panel,'Base template',changed?was+' → '+now:now);
      if(changed)panel.append(ui('p','warn','Verify the new template’s defaults on a lab BIG-IP. Replay covers explicit rules only.'));
      line(panel,'Protection',list(doc.policy.urls).length+' HTTP URLs · '+list(doc.policy['json-profiles']).length+' JSON profiles · '+['headers','parameters','filetypes','cookies','signatures','signature-sets'].reduce((n,k)=>n+list(doc.policy[k]).length,0)+' other declarations · '+alerts.length+' review findings',button('Edit protection',()=>go('protect')));
      if(alerts.length){
        const details=fold(panel,'Review findings ('+alerts.length+')');
        details.open=true;
        for(const f of alerts.slice(0,10))details.append(ui('p',f.level==='Check'?'bad':'warn',f.path.join(' / ')+' · '+f.text));
        if(alerts.length>10)details.append(el('p','See all findings in Advanced tools.'));
      }
      const remote=live.report();
      if(remote||live.active())line(panel,'Sandbox VE',remote?remote.verdict+' · '+remote.records+' requests · '+(remote.restored?'Baseline restored':'Verify restoration'):'Check the active controller session',button('Return to replay',()=>go('test')));
      if(live.active())panel.append(ui('p','warn','An active session may still retain traffic. Return to replay to verify cleanup and purge.'));
      const report=traffic.report();
      const valid=report&&!report.sample&&$('pair').value==='draft';
      const summary=valid?report.cases.length+' requests · '+report.changed+' changed · '+report.review+' need review':'No current test results for this draft.';
      line(panel,creating?'Optional local test':'Local replay',summary,
        button(valid?'View results':creating?'Test with saved traffic':'Test now',()=>go('test')));
      if(valid)panel.append(el('p','Estimated changes only. '+report.newBlocks+' new block flags and '+report.lostBlocks+' lost block flags. Confirm enforcement in a BIG-IP lab.'));
      const verified=remote?.verdict==='PASS'&&remote.cleanup&&remote.restored&&!live.active();
      const decision=live.active()?'Finish cleanup and purge traffic before staging.':
        remote?.verdict==='FAIL'?'Replay failed. Review changed decisions and revise the draft.':
        remote&&!verified?'Sandbox evidence is incomplete. Run the comparison again.':
        alerts.some(x=>x.level==='Check')?'Resolve validation findings before staging.':
        verified?'Sandbox checks passed. Review the proposed targets and policy name.':
        valid?'Local estimate only. Check possible false positives and lost protection on a sandbox.':
        'Untested draft. Run a comparison before staging.';
      const readiness=creating?panel:card('Readiness for staging',decision);
      if(!creating&&required())readiness.append(el('p','Fleet staging requires a recent sandbox PASS and verified purge for this draft.'));
      if(valid)line(readiness,'Local impact',report.newBlocks+' potential new blocks · '+report.lostBlocks+' potential protection losses · '+report.review+' unresolved');
      if(remote)line(readiness,'Sandbox impact',remote.cases.filter(x=>x.baseline.decision==='allow'&&x.candidate.decision==='block').length+' newly blocked · '+remote.cases.filter(x=>x.baseline.decision==='block'&&x.candidate.decision==='allow').length+' newly allowed · '+remote.gaps+' capture gaps');
      if(diff.length){
        const d=fold(panel,'View '+(diff.length>500?'500+':diff.length)+' field changes');
        for(const x of diff.slice(0,100)){
          const safe=v=>v===undefined?'—':Array.isArray(v)?v.length+' entries':object(v)?'Object':String(JSON.stringify(v)).slice(0,100);
          line(d,x.change+' · '+x.path.join(' / '),safe(x.before)+' → '+safe(x.after));
        }
        if(diff.length>100)d.append(el('p','Open Advanced tools to see additional differences.'));
      }else panel.append(el('p','No field changes since the initial policy.'));
    }else{
      line(panel,'XML settings',doc.raw===original.raw?'No changes.':'Edited copy. Local replay requires a declarative JSON export.',button('Edit flags',()=>go('protect')));
      if(doc.raw!==original.raw){
        const d=fold(panel,'Compare XML sources');
        for(const x of [original,doc])d.append(ui('pre','sourceBox',x.raw));
      }
    }
    nav(()=>go(doc.xml||creating?'protect':'test'));
    footer.append(button('Save on this browser',()=>work.saveLocal()),button('Save encrypted copy',()=>$('checkpoint').click()),button('Download '+(doc.xml?'XML':'JSON'),()=>$('exportDoc').click(),'primary'));
    const more=card('Next steps');
    if(!destination&&doc.policy&&origin!=='example')line(more,'Optional fleet staging','Select fleet targets and confirm a separate plan. Studio sign-in is required.',button('Review staging',()=>secured(()=>go('stage'))));
    line(more,'Work on another policy','Save a copy before you leave this draft.',button('Start over',reset));
  }
  function creationCard(doc){
    const section=card('Deploy an inactive policy','Create a new policy in /Common. Existing policies and virtual servers stay unchanged.');
    const connect=button('Connect to BIG-IP',()=>secured(()=>go('target')));
    if(creation()===false){
      section.append(ui('p','warn','Direct creation requires a Studio administrator and ALLOW_INACTIVE_CREATE=yes. You can still download this draft.'));
      return;
    }
    if(targetId&&!devices.connected().some(d=>d.id===targetId)){
      section.append(el('p',destination?'Reconnect to '+destination.name+' · '+destination.host+' to continue.':'Reconnect to your saved BIG-IP or choose another device.'));
    }
    if(!devices.connected().length){
      line(section,'Choose a destination','Sign in and select a BIG-IP. Your draft will stay open.',connect);
      return;
    }
    const select=field(section,'Connected BIG-IP',el('select'));
    select.add(new Option('Select a connected device',''));
    for(const d of devices.connected())select.add(new Option(d.name+' · '+d.host,d.id));
    select.value=destination?.id||'';
    const review=button('Preview deployment',()=>previewCreation(doc,destination),'primary');
    const refresh=()=>{
      destination=devices.connected().find(d=>d.id===select.value)??null;
      review.disabled=!destination||live.active();
    };
    select.onchange=()=>{refresh();targetId=destination?.id||'';saveDraft('review')};
    refresh();
    section.append(connect);
    line(section,'/Common/'+nameOf(doc),live.active()?'Finish replay and verify cleanup first.':'Inactive · No virtual server · New name only',review);
  }
  async function previewCreation(doc,device){
    check(device&&doc===work.state().doc&&!live.active(),'Reconnect the target and review the current draft.');
    const dialog=ui('dialog','inactiveDialog'),title=el('h2','Review inactive deployment');
    creationDialog=dialog;
    dialog.setAttribute('aria-label','Review inactive deployment');
    const status=el('p','Checking device membership, version, policy settings and name availability…');
    status.setAttribute('role','status');
    const cancel=button('Cancel',()=>dialog.close()),controls=ui('div','actions');
    controls.append(cancel);
    dialog.append(title,el('p',device.name+' · '+device.host),status,controls);
    dialog.onclose=()=>{dialog.remove();if(creationDialog===dialog)creationDialog=null};
    document.body.append(dialog);dialog.showModal();
    const input={id:device.id,raw:doc.raw};
    let plan;
    try{
      plan=await api('bigip/create-preview',input);
      check(plan.host===device.host&&plan.name===nameOf(doc)&&plan.ticket,'The target or draft changed. Review again.');
    }catch(e){
      status.textContent=e.message;status.className='bad';cancel.textContent='Close';return;
    }
    if(!dialog.open)return;
    const details=el('div');
    line(details,plan.fullPath,'New inactive policy · No virtual server');
    line(details,'TMOS '+plan.target.version+' build '+plan.target.build,'Validation · '+plan.target.schema);
    line(details,displayTemplate(doc.policy),describe(modeOf(doc))+' · '+list(doc.policy.urls).length+' paths · '+list(doc.policy.methods).length+' methods');
    const panel=fold(details,'View exact JSON and SHA-256');
    panel.append(el('code',plan.hash),ui('pre','sourceBox',plan.preview));
    const confirm=field(details,'Type '+plan.name+' to confirm',el('input'));
    confirm.autocomplete='off';confirm.spellcheck=false;
    status.textContent='This writes to the connected BIG-IP. Review expires in five minutes. No changes have been made.';
    dialog.insertBefore(details,controls);
    const submit=button('Deploy inactive policy',async()=>{
      if(submit.disabled)return;
      check(confirm.value===plan.name&&work.state().doc===doc&&!live.active(),'Review the current policy again.');
      submit.disabled=cancel.disabled=confirm.disabled=true;
      dialog.oncancel=e=>e.preventDefault();
      status.textContent='Importing and verifying the policy. Keep this window open…';
      let result;
      try{
        result=await api('bigip/create-inactive',{...input,ticket:plan.ticket,confirm:confirm.value});
      }catch(e){
        result={message:e.message+' Check BIG-IP before trying again.'};
      }
      if(!dialog.open)return;
      dialog.oncancel=null;
      details.remove();submit.remove();cancel.disabled=false;cancel.textContent='Close';
      if(!result.verified){
        title.textContent='Deployment needs review';
        status.className='bad';status.textContent=result.message;
        controls.append(button('Refresh policies',()=>{
          dialog.close();devices.inspectAfterWrite(device.id);go('device');
        }));
        return;
      }
      title.textContent='Inactive policy verified';
      status.className='verified';
      status.textContent=result.fullPath+' · No virtual servers attached. Studio verified the settings you submitted against a fresh export.';
      clearDraft();devices.created(result);
      controls.append(button('View policies',()=>{dialog.close();go('device')},'primary'));
    },'primary');
    submit.disabled=true;
    confirm.oninput=()=>{submit.disabled=confirm.value!==plan.name};
    controls.append(submit);
  }
  function stage(){
    heading('Review staging targets',staging()?'Choose simulated targets to rehearse distribution. No BIG-IP will be contacted.':'Choose configured lab targets. A staged copy is separate from your active policy.');
    invalidate();$('revision').value='workspace';
    for(const input of $('devices').querySelectorAll('input'))input.checked=false;
    nav(()=>{invalidate();go('review')});
    footer.firstElementChild.textContent='← Back to review';
  }
  function go(to){
    if(screen==='test'&&to!=='test'&&live.active()&&!live.report()&&!confirm('Leave replay? The controller will continue until cleanup or expiry. Return to this step to check status.'))return;
    apply=captureProtection=null;dirty=false;active=true;screen=to;
    document.body.classList.add('guidedMode');
    $('switchView').textContent='Advanced tools';
    $('welcome').hidden=true;pane.replaceChildren();footer.replaceChildren();
    if(to==='target')devices.selectForDraft(d=>{destination=d;targetId=d.id;go('review')});
    const section=({test:'lab',stage:'fleet',device:'sources',target:'sources'})[to]||'guided';
    show(section);progress();
    if(to==='compare'){
      heading('Test a policy change','Use two declarative JSON files for local testing. For live capture, start with the source BIG-IP.');
      const c=card('Compare saved policies','Your files stay in this tab. The next step accepts HAR, NDJSON or JSON traffic.');
      const inputs=ui('div','two');c.append(inputs);
      const files=['Original policy','Modified policy'].map(title=>{
        const f=el('input');f.type='file';f.accept='.json';field(inputs,title,f);return f;
      });
      const proceed=async()=>{
        check(files.every(f=>f.files[0]),'Choose both JSON policies.');
        const [base,next]=await Promise.all(files.map(f=>read(f.files[0])));
        if(screen!=='compare'||!c.isConnected)return;
        documentOf(base);documentOf(next);
        if(!work.permit())return;
        pending='pair';try{work.open(next,'Imported policy pair',base,false)}finally{pending=''}
      };
      const d=card('Capture from BIG-IP','Import the attached JSON policy, edit the draft, then select Capture from BIG-IP in Test.');
      d.append(button('Connect to BIG-IP',()=>secured(()=>go('device'))));
      nav(()=>go('start'),proceed,'Choose traffic');
    }else if(to==='target'){
      heading('Choose a BIG-IP for '+nameOf(work.state().doc),'Connect to the management interface, then choose Use this BIG-IP to return to Review. No policy will be written yet.');
      nav(()=>go('review'));
    }else if(to==='device'){
      heading('Choose or create a BIG-IP policy','Connect to read an existing policy or create a new inactive policy on this device.');
      nav(()=>go('start'));
    }else ({start,basics,protect:protection,test,review,stage})[to]();
    if(to==='review')saveDraft('review');
    resumePanel();draftStatus();
    $('stepTitle').focus({preventScroll:true});
  }
  function reset(){
    if(recording){
      if(!confirm('Start over and discard the unfinished policy in this tab?'))return;
      clearDraft();
    }else if(!discard()||!work.permit())return;
    destination=null;origin=pending='';work.clear();traffic.clear();invalidate();go('start');
  }
  function opened(){
    origin=pending||'import';
    if(origin!=='new'){destination=null;recording=false}
    pending='';traffic.clear();$('pair').value='draft';
    if(active){go(restoring?.step??(origin==='pair'?'test':origin==='new'?'protect':'basics'));return}
    screen='basics';show('work');
  }
  function advanced(id='work'){
    if(active){
      if(screen==='basics'&&!work.state().doc&&!dirty)apply=null;
      if(apply)apply();
      if(screen==='stage')invalidate();
      if(!work.state().doc&&id==='work'){
        active=false;work.open(pretty(compile(defaults())),'Quick builder');screen='start';placeholder=work.state().generation;
      }
    }
    active=false;document.body.classList.remove('guidedMode');
    $('switchView').textContent='Return to wizard';
    $('practiceTraffic').hidden=true;$('runTraffic').classList.add('primary');
    show(id);
  }
  function resume(){
    if(!work.state().doc)return go('start');
    if(screen==='start'&&work.state().generation===placeholder){work.clear();return go('start')}
    if(screen==='test'&&work.state().doc.xml)screen='review';
    go(screen==='target'?'review':['start','device','stage'].includes(screen)?'basics':screen);
  }
  function create(device=null){
    if(!recording&&!work.permit())return;
    if(recovery.current&&!confirm('Replace the unfinished policy in this tab with a new draft?'))return;
    clearDraft();recording=true;targetId=device?.id||'';
    destination=device;work.clear();traffic.clear();origin='create';go('basics');
  }
  $('chooseNew').onclick=guard(()=>create());
  $('chooseDevice').onclick=guard(()=>secured(()=>go('device')));
  $('chooseTest').onclick=guard(()=>go('compare'));
  $('chooseFile').onclick=()=>$('docFile').click();
  $('chooseDemo').onclick=guard(()=>openNew(samplePolicy(3),'example',samplePolicy(6)));
  $('switchView').onclick=guard(()=>active?advanced():resume());
  window.addEventListener('beforeunload',e=>{
    if((active&&dirty&&!recording)||(recovery.current&&recovery.warning)){e.preventDefault();e.returnValue=true}
  });
  $('liveReplay').addEventListener('replaychange',syncReplay);
  new MutationObserver(syncReplay).observe($('trafficStatus'),{childList:true});
  return {discard,create,viewPolicies:()=>go('device'),start:()=>go('start'),opened,advanced,
    reviewDraft(){go('test');msg('Updated the local draft. Compare both policies on the isolated VE before considering any device changes.')},

    changed(){
      if(initializing)return;
      const id=work.state().generation;
      queueMicrotask(()=>{
        if(id!==work.state().generation)return;
        if(!work.state().doc){
          if(!active){if(recording)clearDraft();origin='';screen='start'}
          return;
        }
        if(recording&&!active)saveDraft(recovery.current?.step||'protect');
        if(active&&screen==='protect')go('protect');
      });
    },
    signedOut(expired){
      destination=null;creationDialog?.close();
      if(!expired){clearDraft();origin=pending='';go('start')}
      else if(active&&['device','stage','target','review'].includes(screen))go(screen==='device'?'start':'review');
      else if(!active)show('work');
    }
  };
}
