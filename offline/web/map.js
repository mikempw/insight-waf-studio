// Graph data comes from the same Rust snapshots as the verification report.
// A focused, paged view keeps high fan-out configurations usable.
let baseMap=null,mapShown=null,mapResize=null;
function clearMap(){
 mapResize?.disconnect();mapResize=null;mapShown=null;
 $('mapHost').replaceChildren()
}
function mapUnits(n,unit){return n+' '+unit+(n===1?'':'s')}
function displayMap(m,expand=false,verdict='',suite=null){
 if(!m){clearMap();return}
 if(mapShown===m)return;
 clearMap();mapShown=m;
 if(!m.before){
  const p=el('p',m.reason||'Dependency map unavailable.');p.className='refNote';$('mapHost').append(p);return
 }
 const box=el('details','');box.id='dependencyMap';box.className='panel';
 const head=el('summary','');
 const caption=m.after?mapUnits(m.application_count,'affected application')+' · '+mapUnits(m.virtual_count,'virtual server'):mapUnits(m.before.application_count,'application')+' · '+mapUnits(m.before.shared_count,'shared object');
 head.append(el('strong','Application dependency map'),el('span',caption));
 const view=el('div','');view.id='mapView';
 box.append(head,view);$('mapHost').append(box);
 let built=false;
 box.ontoggle=()=>{
  if(box.open&&!built&&mapShown===m){built=true;mapExplorer(view,m,verdict,suite)}
 };
 box.open=expand;
}
function mapExplorer(view,m,verdict,suite){
 const names=m.objects;
 const change=new Map(m.changes.map(r=>[r.id,r]));
 const affected=new Set(m.affected_applications);
 const name=k=>k.includes(' /')?k.slice(k.indexOf(' /')+1):k;
 const kind=k=>k.includes(' /')?k.slice(0,k.indexOf(' /')):k;
 const clean=i=>name(names[i]);
 const label=mapUnits;
 const button=(title,fn)=>{const b=el('button',title);b.type='button';b.onclick=fn;return b};
 const block=(cls,tag='div')=>{const d=el(tag,'');d.className=cls;return d};
 function build(s){
  const users=Array.from({length:names.length},()=>[]);
  s.dependencies.forEach((targets,i)=>targets?.forEach(j=>users[j].push(i)));
  const roots=m.applications.map(()=>[]);
  for(const [k,id] of Object.entries(s.owners))roots[id].push(Number(k));
  return {s,users,roots,shared:new Map(s.shared.map(item=>[item.id,item]))}
 }
 const original=build(m.before),candidate=m.after?build(m.after):null;
 const options=candidate?[original,candidate]:[original];
 const both=(a,b)=>candidate?a+' → '+b:String(a);
 const bar=block('mapStats');view.append(bar);
 function metric(value,text){const d=el('div','');d.append(el('strong',value),el('small',text));bar.append(d)}
 if(m.after){
  metric(m.application_count,'Affected applications');
  metric(m.direct+' / '+m.indirect,'Direct / indirect virtuals');
  metric(both(m.before.shared_count,m.after.shared_count),'Shared objects · before → proposed');
  metric(both(m.before.cross_application_count,m.after.cross_application_count),'Shared across apps')
 }else{
  metric(m.before.application_count,'Applications');metric(m.before.virtual_count,'Virtual servers');
  metric(m.before.shared_count,'Shared objects');metric(m.before.cross_application_count,'Shared across apps')
 }
 if(verdict==='FAIL'||verdict==='ERROR'){const warning=el('p','Verification failed. The map shows modeled references for diagnosis only.');warning.className='refNote';view.append(warning)}
 const body=block('mapBody'),side=el('aside',''),detail=block('mapDetail');
 view.append(body);body.append(side,detail);
 const filter=el('select','');filter.id='mapFilter';filter.setAttribute('aria-label','Map category');
 for(const [key,title,count] of [
  ['changes','Changes',m.changes.length],
  ['shared','Shared objects',new Set(options.flatMap(o=>[...o.shared.keys()])).size],
  ['apps','Applications',m.applications.length],['objects','All objects',names.length]
 ]){
  if(count)filter.add(new Option(title+' ('+count+')',key))
 }
 const search=el('input','');search.id='mapSearch';search.type='search';search.placeholder='Find an object or app';search.setAttribute('aria-label','Search dependency map');search.autocomplete='off';
 const list=block('mapList'),nav=block('mapPager');side.append(filter,search,list,nav);
 const foot=block('mapFooter row');foot.append(el('small','Applications use explicit app-service paths. Each ungrouped virtual counts separately. Shared objects reach multiple virtuals. Only declared local objects are linked. Dynamic paths may be missing.'),button('Export map',()=>save('dependency-map.json',JSON.stringify(m,null,2))));
 view.append(foot);
 let snapshot=original,focus=null,rows=[],page=0,history=[],direction='users',pathPage=0;
 function present(o,entry){return entry.app?!!o.roots[entry.id]?.length:o.s.dependencies[entry.id]!=null}
 const titleFor=entry=>entry.app?m.applications[entry.id]:names[entry.id];
 const isSame=(a,b)=>a&&b&&a.id===b.id&&a.app===b.app;
 const score=(id)=>Math.max(...options.map(o=>o.shared.get(id)?.virtual_count||0));
 function select(entry,remember=true){
  if(remember&&focus&&!isSame(focus,entry)){
   history.push({entry:focus,snapshot,direction});if(history.length>50)history.shift()
  }
  focus=entry;pathPage=0;
  if(focus&&!present(snapshot,focus))snapshot=options.find(s=>present(s,focus))||original;
  direction=focus&&(focus.app||snapshot.s.owners[focus.id]!=null||!snapshot.users[focus.id].length)?'deps':'users';
  drawList();render()
 }
 function pageButtons(host,at,size,length,fn){
  host.replaceChildren();
  if(length<=size)return;
  const prev=button('Previous',()=>fn(at-1)),next=button('Next',()=>fn(at+1));
  prev.disabled=!at;next.disabled=(at+1)*size>=length;
  host.append(prev,el('small',(at*size+1)+'–'+Math.min(length,(at+1)*size)+' of '+length),next)
 }
 function reload(){
  page=0;history=[];
  const key=filter.value,term=search.value.toLowerCase();
  if(key==='changes')rows=m.changes.slice().sort((a,b)=>b.application_count-a.application_count||b.virtual_count-a.virtual_count).map(c=>({id:c.id}));
  else if(key==='shared')rows=names.map((_,id)=>({id})).filter(e=>score(e.id)>1).sort((a,b)=>score(b.id)-score(a.id));
  else if(key==='apps')rows=m.applications.map((_,id)=>({id,app:true})).sort((a,b)=>Number(affected.has(b.id))-Number(affected.has(a.id)));
  else rows=names.map((_,id)=>({id}));
  if(term)rows=rows.filter(e=>titleFor(e).toLowerCase().includes(term)||(e.app&&options.some(s=>s.roots[e.id].some(id=>names[id].toLowerCase().includes(term)))));
  select(rows[0]||null,false)
 }
 function drawList(){
  list.replaceChildren();
  const n=6;
  for(const entry of rows.slice(page*n,page*n+n)){
   const id=entry.id,key=titleFor(entry),c=change.get(id);
   const item=button('',()=>select(entry));
   item.setAttribute('aria-current',!!isSame(focus,entry));item.title=key;
   let hint=kind(key);
   if(entry.app)hint=(affected.has(id)?'Affected · ':'')+'Virtuals '+both(original.roots[id].length,candidate?.roots[id].length);
   else if(filter.value==='shared')hint=label(score(id),'virtual')+' at peak · '+kind(key);
   else if(c)hint=c.action+' · '+label(c.application_count,'app')+' · '+label(c.virtual_count,'virtual');
   item.append(el('b',name(key)),el('small',hint));list.append(item)
  }
  pageButtons(nav,page,n,rows.length,p=>{page=p;select(rows[p*n])})
 }
 function roots(o){return focus.app?o.roots[focus.id]:present(o,focus)?[focus.id]:[]}
 function reach(o){
  const queue=roots(o).slice(),via=new Map(queue.map(id=>[id,null]));
  for(let i=0;i<queue.length;i++){
   const parent=queue[i];
   if(focus.app)continue;
   for(const kid of o.users[parent])if(!via.has(kid)){via.set(kid,parent);queue.push(kid)}
  }
  const vs=queue.filter(id=>o.s.owners[id]!=null);
  return {via,vs,apps:new Set(vs.map(id=>o.s.owners[id])).size}
 }
 function render(){
  mapResize?.disconnect();mapResize=null;detail.replaceChildren();
  if(!focus){detail.append(el('p','No matches in this category.'));return}
  const toolbar=block('mapToolbar'),tools=block('controls');
  const current=titleFor(focus);
  const h=el('div','');h.append(el('small',focus.app?'Application':kind(current)),el('h3',name(current)));
  toolbar.append(h,tools);detail.append(toolbar);
  if(history.length)tools.append(button('Back',()=>{const state=history.pop();focus=state.entry;snapshot=state.snapshot;direction=state.direction;pathPage=0;drawList();render()}));
  if(candidate)for(const o of options){
   const t=button(o===original?'Before':'Proposed',()=>{snapshot=o;render()});
   t.setAttribute('aria-pressed',o===snapshot);tools.append(t)
  }
  const a=reach(original),b=candidate?reach(candidate):null;
  const info=el('p','Virtual servers '+both(a.vs.length,b?.vs.length)+' · Applications '+both(a.apps,b?.apps)+(b?'  ·  Before → proposed':''));
  info.id='objectReach';detail.append(info);
  const controls=block('mapToolbar'),actions=block('controls');
  if(!focus.app)for(const [k,txt] of [['users','Used by'],['deps','Depends on']]){
   const t=button(txt,()=>{direction=k;render()});t.setAttribute('aria-pressed',direction===k);actions.append(t)
  }
  controls.append(actions,el('small','Select a node to follow its links.'));detail.append(controls);
  if(!present(snapshot,focus))detail.append(el('p','Absent from this snapshot.'));
  else drawGraph(snapshot,roots(snapshot),direction,detail);
  paths(a,b)
 }
 function paths(a,b){
  const group=block('mapPaths');detail.append(group);
  const all=[...new Set([...a.vs,...(b?.vs||[])])];
  all.sort((i,j)=>Number(a.via.has(i)===b?.via.has(i))-Number(a.via.has(j)===b?.via.has(j))||i-j);
  const top=block('mapToolbar'),items=el('div',''),pager=block('mapPager');
  top.append(el('h4',focus.app?'Application virtual servers':'Paths to virtual servers'),pager);group.append(top,items);
  if(!all.length){items.append(el('p','No modeled virtual server reaches this object.'));return}
  function trail(parent,id,side,tag){
   const path=[];
   for(let n=id;n!=null;n=side.via.get(n))path.push(n);
   const row=block('mapTrail');if(tag)row.append(el('span',tag));
   path.reverse();
   const shown=path.length>30?[...path.slice(0,14),null,...path.slice(-14)]:path;
   for(const [j,n] of shown.entries()){
    if(n===null){row.append(el('span','→ '+(path.length-28)+' more objects'));continue}
    if(j)row.append(el('span','→'));
    const t=button(clean(n),()=>select({id:n}));t.title=names[n];row.append(t)
   }
   parent.append(row)
  }
  function draw(){
   items.replaceChildren();
   for(const id of all.slice(pathPage*4,pathPage*4+4)){
    const row=el('article',''),head=block('mapToolbar'),was=a.via.has(id),now=b?.via.has(id);
    const old=was?m.applications[original.s.owners[id]]:null,next=now?m.applications[candidate.s.owners[id]]:null;
    const desc=old&&next&&old!==next?name(old)+' → '+name(next):name(old||next);
    const state=el('span',!b?'Baseline':was&&now?'Both snapshots':was?'Before only':'Proposed only');
    state.className='mapState';state.dataset.removed=!!b&&was&&!now;
    head.append(el('strong',desc),state);row.append(head);
    if(was)trail(row,id,a,b?'Before':'');
    if(now)trail(row,id,b,'Proposed');
    if(suite?.cases?.length){
     const count=suite.cases.filter(c=>c.before?.virtual===clean(id)||c.after?.virtual===clean(id)).length;
     row.append(el('small',label(count,'suite request')+' matched this virtual in either snapshot.'))
    }
    items.append(row)
   }
   pageButtons(pager,pathPage,4,all.length,p=>{pathPage=p;draw()})
  }
  draw()
 }
 function drawGraph(o,start,dir,container){
  const canvas=block('mapCanvas');canvas.id='mapCanvas';container.append(canvas);
  const pages=[0,0,0],size=5;
  const svgNS='http://www.w3.org/2000/svg';
  const svg=document.createElementNS(svgNS,'svg');svg.setAttribute('aria-hidden','true');
  let edges=[];
  function connect(){
   if(!canvas.isConnected||!canvas.offsetWidth)return;
   const vertical=matchMedia('(max-width:650px)').matches;
   const frame=canvas.getBoundingClientRect();svg.replaceChildren();
   for(const [from,to] of edges){
    const a=from.getBoundingClientRect(),b=to.getBoundingClientRect();
    const x=(vertical?a.left+a.width/2:a.right)-frame.left-1,y=(vertical?a.bottom:a.top+a.height/2)-frame.top-1;
    const u=(vertical?b.left+b.width/2:b.left)-frame.left-1,v=(vertical?b.top:b.top+b.height/2)-frame.top-1;
    const mid=vertical?(y+v)/2:(x+u)/2;
    const path=document.createElementNS(svgNS,'path');
    const curve=vertical?'C'+x+' '+mid+' '+u+' '+mid+' '+u+' '+v:'C'+mid+' '+y+' '+mid+' '+v+' '+u+' '+v;
    path.setAttribute('d','M'+x+' '+y+curve+' m0 0 '+(vertical?'l-3 -5 m3 5 l3 -5':'l-5 -3 m5 3 l-5 3'));
    path.setAttribute('fill','none');path.setAttribute('stroke','#518399');path.setAttribute('stroke-width','1.6');
    svg.append(path)
   }
  }
  function paint(){
   mapResize?.disconnect();edges=[];canvas.replaceChildren(svg);
   let frontier=new Map(start.map(i=>[i,[]])),cols=0;
   const seen=new Set(start);
   for(let step=0;step<3&&frontier.size;step++){
    cols++;
    const level=block('mapLevel');canvas.append(level);
    const next=new Map(),ids=[...frontier.keys()],offset=pages[step]*size;
    for(const i of ids.slice(offset,offset+size)){
     const n=button('',()=>select({id:i}));n.className='mapNode';
     n.dataset.focus=!focus.app&&focus.id===i;n.dataset.change=change.has(i);n.dataset.shared=o.shared.has(i);
     const type=kind(names[i])+(change.has(i)?' · '+change.get(i).action:o.shared.has(i)?' · shared':'');
     n.append(el('span',type),el('b',clean(i)));level.append(n);
     for(const from of frontier.get(i))edges.push([from,n]);
     if(step===2)continue;
     for(const j of (dir==='users'?o.users[i]:o.s.dependencies[i])){
      if(seen.has(j))continue;
      if(!next.has(j))next.set(j,[]);
      next.get(j).push(n)
     }
    }
    for(const j of next.keys())seen.add(j);
    if(ids.length>size){
     const controls=block('mapPager');level.append(controls);
     pageButtons(controls,pages[step],size,ids.length,p=>{pages[step]=p;pages.fill(0,step+1);paint()})
    }
    frontier=next
   }
   canvas.style.setProperty('--cols',cols);
   if(window.ResizeObserver){
    mapResize=new ResizeObserver(connect);mapResize.observe(canvas);
    for(const n of canvas.querySelectorAll('button.mapNode'))mapResize.observe(n)
   }
   requestAnimationFrame(connect)
  }
  paint();
  const note=focus.app?'Virtual servers → dependencies':dir==='users'?'Object → consumers':'Object → dependencies';
  container.append(el('small',note+' · Amber marks edits, teal marks shared objects. Up to three levels per view.'))
 }
 filter.onchange=()=>{search.value='';reload()};search.oninput=reload;reload()
}
