import {check,templates,methods,defaults,compile,protections} from './policy.mjs';
import {edit,bind,object,list,pretty} from './document.mjs';
import {samplePolicy} from './traffic.mjs';
import {ingest} from './import.mjs';

// The workspace owns both policy versions. Wizard screens never reduce an
// imported document to the quick builder's schema.
const steps={start:'Start',basics:'Basics',protect:'Protection',test:'Test',review:'Review'};
const nameOf=doc=>doc?.policy?.name||doc?.name;
const modeOf=doc=>doc?.policy?.enforcementMode??doc?.xml?.fields.find(f=>f.type==='mode')?.value;
const describe=v=>v==='blocking'?'Blocking':v==='transparent'?'Transparent':'Inherited or unspecified';

export function wizard({$,el,work,traffic,show,secured,msg,invalidate,staging}){
  let placeholder=-1;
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
    const xml=doc?.xml&&!['start','device'].includes(screen);
    const keys=Object.keys(steps).filter(k=>!xml||k!=='test');
    const current=screen==='device'?'start':screen==='stage'?'review':screen;
    const index=keys.indexOf(current);
    $('stepLabel').textContent='STEP '+(index+1)+' OF '+keys.length+(screen==='stage'?'  /  OPTIONAL STAGING':origin==='example'&&index?'  /  EXAMPLE POLICY':'');
    const list=$('progress');list.replaceChildren();
    for(const [i,key] of keys.entries()){
      const li=ui('li',i<index?'complete':i===index?'current':'');
      const b=button('',()=>{
        if(key==='start'){if(discard())go(key);return}
        apply?.();go(key);
      });
      b.disabled=i>=index;
      if(i===index)b.setAttribute('aria-current','step');
      b.append(el('span',i<index?'✓':String(i+1)),el('b',steps[key]));
      li.append(b);list.append(li);
    }
  }
  function start(){
    heading('Where is your policy?','Choose a starting point. We’ll guide you through the rest.');
    $('welcome').hidden=false;
    const {doc}=work.state();
    if(doc)line(card('Continue working'),nameOf(doc),origin==='example'?'Example draft':'Current draft in this tab',button('Resume draft',()=>go('basics')));
  }
  function basics(){
    const {doc,label}=work.state(),p=doc?.policy,xml=doc?.xml;
    const fresh=origin==='create'&&!doc;
    const initial=fresh?defaults():null;
    const name0=fresh?'':nameOf(doc);
    heading(fresh?'Set up your policy':'Check the policy settings',fresh?'Start in Transparent mode to monitor requests before blocking them.':'You’re working on a copy. Your original policy stays unchanged.');
    const panel=card('Policy details');
    if(!fresh)panel.append(ui('p','fileOrigin',(xml?'XML':'JSON')+'   /   '+label));
    const grid=ui('div','two');panel.append(grid);
    const name=field(grid,'Policy name',el('input'));name.value=name0;name.placeholder='customer-portal';name.autocomplete='off';
    name.readOnly=!!p?.fullPath||!!xml;name.maxLength=48;
    if(name.readOnly)name.title='Kept unchanged to preserve policy references';
    const template=fresh?initial.template:p?.template?.name;
    const templateField=field(grid,'Base template',el('select'));
    const editableTemplate=fresh||(origin==='new'&&Object.hasOwn(templates,template));
    if(editableTemplate){
      for(const [v,t] of Object.entries(templates))templateField.add(new Option(t,v));
      templateField.value=template;
    }else{
      templateField.add(new Option(Object.hasOwn(templates,template)?templates[template]:String(template||'From original policy')));
      templateField.disabled=true;
    }
    const old=fresh?'transparent':modeOf(doc);
    let selected=old;
    if(!xml||old){
      const modes=el('fieldset');modes.append(el('legend','Enforcement mode'));
      const choices=ui('div','two modes');modes.append(choices);
      const options=[['transparent','Transparent','Monitor requests without blocking.'],['blocking','Blocking','Enforce configured blocking rules.']];
      if(!['transparent','blocking'].includes(old))options.unshift([old,'Keep existing','Leave the original mode unchanged.']);
      for(const [key,title,help] of options){
        const l=el('label'),radio=el('input');radio.type='radio';radio.name='wizardMode';radio.checked=old===key;radio.value=key||'inherit';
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
        input.checked=input.disabled=initial.methods.includes(m);
        const label=el('label');label.append(input,m);controls.append(label);return input;
      });
      paths=field(scope,'Explicit paths, one per line',el('textarea'));paths.rows=3;paths.placeholder='/orders';
      scope.append(el('p','These extend the template. Add JSON endpoints in the next step.'));
    }
    panel.oninput=()=>dirty=true;
    apply=()=>{
      const n=name.value.trim();
      if(fresh){
        initial.name=n;initial.template=templateField.value;initial.mode=selected;
        initial.paths=paths.value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
        initial.methods=verbs.filter(v=>v.checked).map(v=>v.value);
        const raw=pretty(compile(initial));dirty=false;pending='new';
        work.open(raw,'New policy',raw,false,true);return;
      }
      if(n!==name0)check(/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(n),'Start with a letter and use up to 48 letters, digits, dashes or underscores.');
      const changeTemplate=editableTemplate&&templateField.value!==template;
      if(xml&&selected!==old){
        const x=ingest(doc.raw,true);x.fields.find(f=>f.type==='mode').value=selected;
        replaceXML(x);
      }else if(p&&(selected!==old||n!==name0||changeTemplate)){
        use(edit(doc,policy=>{
          if(n!==name0)policy.name=n;
          if(selected!==old)policy.enforcementMode=selected;
          if(changeTemplate)policy.template.name=templateField.value;
        }));
      }
      dirty=false;
    };
    nav(()=>{if(discard())go('start')},()=>{apply();if(!fresh)go('protect')},'Choose protection');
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
              dirty=!!changes.size;
            };
            td.append(b);
          }else td.textContent='—';
          tr.append(td);
        }
        body.append(tr);
      }
    }
    filter.oninput=render;render();
    apply=()=>{
      if(!changes.size)return;
      if(rows){
        for(const [r,edits] of changes)for(const [key,v] of Object.entries(edits))r.values[key].value=v;
        replaceXML(rows);
      }else use(edit(doc,p=>{
        for(const [r,edits] of changes)Object.assign(p['blocking-settings'].violations[r.i],edits);
      }));
      changes.clear();
    };
  }
  function protection(){
    const {doc}=work.state(),p=doc.policy;
    heading('What should the policy check?',nameOf(doc)+' · '+describe(modeOf(doc))+'. Keep the current settings or adjust them here.');
    if(p){
      const profiles=list(p['json-profiles']);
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
        use(bind(base,{profile:name,target:'urls',protocol:'https',name:path}));go('protect');
        msg('Added '+path+' to '+name+'. Review inherited limits before staging.');
      };
      add.append(button('Add endpoint',addPath));c.append(add);
      c.append(el('p','Studio creates a profile that parses parameters when Content-Type matches *json*. Limits inherit device defaults.'));
      pathEl.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();guard(addPath)()}};
      const extra=fold(c,'More profile options');
      const buttons=ui('div','actions');
      buttons.append(button('Create a profile',run(()=>work.profileForm())),button('Assign an existing profile',run(()=>work.binding())));
      extra.append(buttons,el('p','Assign profiles to HTTP URLs, parameters or WebSocket URLs. Use Advanced tools for other content types.'));
      const flags=fold(card('Violation settings'),'Review learn, alarm and block flags');
      flagTable(flags,doc);
      saveFlags=apply;
      apply=()=>{check(!pathEl.value.trim(),'Select Add endpoint to include the path, or clear it to continue.');saveFlags?.()};
      pathEl.oninput=()=>{dirty=true};
    }else flagTable(card('XML violation settings','Only values present in the original XML are editable here.'),doc);
    nav(()=>{apply?.();go('basics')},()=>{apply?.();go(p?'test':'review')},p?'Test policy':'Review policy');
  }
  function test(){
    traffic.useDraft();
    const demo=origin==='example';
    const [a,b]=work.pair();
    heading('Test with saved traffic',demo?'Run the four example requests against the original and your draft. You can also choose a sanitized capture.':
      a===b?'The draft and original are identical. You can check coverage now or go back and change a setting.':'Compare the original with your draft in this tab. You can skip this optional step.');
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
    next.textContent=traffic.report()?'Review policy  →':'Skip test  →';
  }
  function review(){
    const {doc,original,diff,alerts}=work.state();
    heading('Review and save','Download your draft or save an encrypted snapshot to continue later. No policy has been activated.');
    const panel=card(nameOf(doc));
    line(panel,'Enforcement mode',describe(modeOf(doc))+(modeOf(original)!==modeOf(doc)?' · Previously '+describe(modeOf(original)):''),button('Edit basics',()=>go('basics')));
    if(doc.policy){
      line(panel,'Protection',list(doc.policy.urls).length+' HTTP URLs · '+list(doc.policy['json-profiles']).length+' JSON profiles · '+alerts.length+' review findings',button('Edit protection',()=>go('protect')));
      if(alerts.length){
        const details=fold(panel,'Review findings ('+alerts.length+')');
        details.open=true;
        for(const f of alerts.slice(0,10))details.append(ui('p',f.level==='Check'?'bad':'warn',f.path.join(' / ')+' · '+f.text));
        if(alerts.length>10)details.append(el('p','See all findings in Advanced tools.'));
      }
      const report=traffic.report();
      const valid=report&&!report.sample&&$('pair').value==='draft';
      const summary=valid?report.cases.length+' requests · '+report.changed+' changed · '+report.review+' need review':'No current test results for this draft.';
      line(panel,'Local replay',summary,button(valid?'View results':'Test now',()=>go('test')));
      if(valid)panel.append(el('p','Estimated changes only. '+report.newBlocks+' new block flags and '+report.lostBlocks+' lost block flags. Confirm enforcement in a BIG-IP lab.'));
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
    nav(()=>go(doc.xml?'protect':'test'));
    footer.append(button('Save encrypted copy',()=>$('checkpoint').click()),button('Download '+(doc.xml?'XML':'JSON'),()=>$('exportDoc').click(),'primary'));
    const more=card('Next steps');
    if(doc.policy&&origin!=='example')line(more,'Optional staging','Select targets and confirm a separate plan. Studio sign-in is required for this step.',button('Review staging',()=>secured(()=>go('stage'))));
    line(more,'Work on another policy','Save a copy before you leave this draft.',button('Start over',reset));
  }
  function stage(){
    heading('Review staging targets',staging()?'Choose simulated targets to rehearse distribution. No BIG-IP will be contacted.':'Choose configured lab targets. A staged copy is separate from your active policy.');
    invalidate();$('revision').value='workspace';
    for(const input of $('devices').querySelectorAll('input'))input.checked=false;
    nav(()=>{invalidate();go('review')});
    footer.firstElementChild.textContent='← Back to review';
  }
  function go(to){
    apply=null;dirty=false;active=true;screen=to;
    document.body.classList.add('guidedMode');
    $('switchView').textContent='Advanced tools';
    $('welcome').hidden=true;pane.replaceChildren();footer.replaceChildren();
    const section=({test:'lab',stage:'fleet',device:'sources'})[to]||'guided';
    show(section);progress();
    if(to==='device'){
      heading('Select a BIG-IP policy','Connect using the management address, then choose a policy. Studio reads a copy over HTTPS.');
      nav(()=>go('start'));
    }else ({start,basics,protect:protection,test,review,stage})[to]();
    $('stepTitle').focus({preventScroll:true});
  }
  function reset(){
    if(!discard()||!work.permit())return;
    origin=pending='';work.clear();traffic.clear();invalidate();go('start');
  }
  function opened(){
    origin=pending||'import';
    pending='';traffic.clear();$('pair').value='draft';
    if(active){go(origin==='new'?'protect':'basics');return}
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
    go(['start','device','stage'].includes(screen)?'basics':screen);
  }
  $('chooseNew').onclick=guard(()=>{
    if(!work.permit())return;
    work.clear();traffic.clear();origin='create';go('basics');
  });
  $('chooseDevice').onclick=guard(()=>secured(()=>go('device')));
  $('chooseFile').onclick=()=>$('docFile').click();
  $('chooseDemo').onclick=guard(()=>openNew(samplePolicy(3),'example',samplePolicy(6)));
  $('switchView').onclick=guard(()=>active?advanced():resume());
  window.addEventListener('beforeunload',e=>{if(active&&dirty){e.preventDefault();e.returnValue=true}});
  new MutationObserver(syncReplay).observe($('trafficStatus'),{childList:true});
  return {discard,start:()=>go('start'),opened,advanced,
    changed(){
      if(initializing)return;
      const id=work.state().generation;
      queueMicrotask(()=>{
        if(id!==work.state().generation)return;
        if(!work.state().doc){if(!active){origin='';screen='start'}return}
        if(active&&screen==='protect')go('protect');
      });
    },
    signedOut(expired){
      if(!expired){origin=pending='';go('start')}
      else if(active&&['device','stage'].includes(screen))go(screen==='stage'?'review':'start');
      else if(!active)show('work');
    }
  };
}
