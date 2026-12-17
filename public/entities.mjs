import {edit,list,object} from './document.mjs';
import {violationNames} from './catalog.mjs';
import {check} from './policy.mjs';

const staging=['performStaging','Stage this rule'];
const signatures=['attackSignaturesCheck','Inspect attack signatures'];
const flags=[['learn','Learn'],['alarm','Alarm'],['block','Block']];
const size=(key,title)=>['check'+key[0].toUpperCase()+key.slice(1),title,key];
const groups={
  headers:['HTTP headers','Add an explicit header or adjust a declared rule. Use VIOL_MANDATORY_HEADER for required headers and VIOL_HEADER_REPEATED for duplicates.',
    [['mandatory','Required'],['allowRepeatedOccurrences','Allow repeated headers'],['checkSignatures','Inspect attack signatures'],['maskValueInLogs','Mask values in logs']]],
  parameters:['Query parameters','New rules apply globally to a named query parameter. Review VIOL_PARAMETER_EMPTY_VALUE, VIOL_PARAMETER_REPEATED and VIOL_PARAMETER_VALUE_LENGTH under Violation actions.',
    [['allowEmptyValue','Allow empty values'],['allowRepeatedParameterName','Allow repeated names'],['checkMaxValueLength','Limit value length','maximumLength'],['sensitiveParameter','Sensitive parameter'],signatures,staging]],
  filetypes:['File types','Enter the extension without a dot. Limits use bytes. Review VIOL_FILETYPE and the URL, query string and POST data length violation actions.',
    [['allowed','Allow this file type'],size('urlLength','Limit URL length'),size('queryStringLength','Limit query length'),size('postDataLength','Limit POST body length'),staging]],
  cookies:['Cookies','Edit explicit cookie settings. Validate enforcement and cookie integrity on the VE.',
    [['enforcementType','Cookie enforcement',['allow','enforce']],['accessibleOnlyThroughTheHttpProtocol','HTTP only'],['securedOverHttpsConnection','Secure'],['maskValueInLogs','Mask values in logs'],signatures,staging]],
  urls:['HTTP URLs','New rules use an exact HTTPS path. Existing bindings stay in place. Review VIOL_URL and VIOL_MANDATORY_REQUEST_BODY.',
    [['isAllowed','Allow this URL'],['mandatoryBody','Require a request body'],['disallowFileUploadOfExecutables','Disallow executable uploads'],signatures,staging]],
  signatures:['Attack signatures','Edit existing overrides by name or signature ID. Verify signature coverage and staging on the VE.',
    [['enabled','Enabled'],staging,...flags]],
  'signature-sets':['Signature sets','Edit the actions of existing sets. Their filters and member lists stay in place.',flags],
  violations:['Violation actions','Choose an action for a policy violation. Block flags take effect only in blocking mode. Confirm inherited settings on the VE.',flags]
};
const getRows=(p,key)=>key==='violations'?p['blocking-settings']?.violations:p[key];
const validRow=(key,r)=>object(r)&&!('$ref' in r||'$action' in r)&&
  (typeof r.name==='string'||key==='signatures'&&r.signatureId!==undefined)&&
  (key!=='parameters'||r.parameterLocation==='query'&&r.level==='global'&&['user-input',undefined].includes(r.valueType));
const display=v=>typeof v==='string'?v:JSON.stringify(v);
const normalize=(k,name,p)=>k==='headers'||p.caseInsensitive===true?name.toLowerCase():name;
function newRow(k,name,p){
  check(typeof name==='string'&&name.length>0&&name.length<=256,'Enter a name up to 256 characters.');
  if(k==='violations')check(violationNames.includes(name),'Choose a violation.');
  else if(k==='urls')check(/^\/[a-zA-Z0-9._~/-]*$/.test(name)&&!name.includes('//')&&!/\/\.{1,2}(?:\/|$)/.test(name),'Enter a simple exact path such as /orders.');
  else if(k==='filetypes')check(/^[\w-]+$/.test(name),'Enter an extension such as pdf.');
  else check(/^[A-Za-z0-9_.-]+$/.test(name),'Use letters, numbers, periods, underscores or hyphens.');
  check(!['signatures','signature-sets'].includes(k),'Select an existing override.');
  check(!list(getRows(p,k)).some(x=>typeof x?.name==='string'&&normalize(k,x.name,p)===normalize(k,name,p)),'That name is already declared. Edit the existing rule or review its scope in Advanced tools.');
  if(k==='violations')return {name};
  if(k==='parameters')return {name,type:'explicit',level:'global',parameterLocation:'query',valueType:'user-input'};
  if(k==='urls')return {name,type:'explicit',protocol:'https'};
  return {name,type:'explicit'};
}
export function validateExistingPatch(key,row,patch){
  check(Object.hasOwn(groups,key)&&validRow(key,row),'Choose a supported existing declaration.');
  applyRulePatch(key,{...row},patch);
}
function applyRulePatch(key,row,patch){
  const allowed=new Set();
  for(const [field,label,extra] of groups[key][2]){
    allowed.add(field);
    if(Object.hasOwn(patch,field)){
      const value=patch[field];
      if(value===undefined)delete row[field];
      else{
        check(Array.isArray(extra)?extra.includes(value):typeof value==='boolean','Check '+label+'.');
        row[field]=value;
      }
    }
    if(typeof extra==='string'){
      allowed.add(extra);
      if(Object.hasOwn(patch,extra)){
        if(patch[extra]===undefined)delete row[extra];else row[extra]=patch[extra];
      }
      if(row[field]===true||Object.hasOwn(patch,extra)&&row[extra]!==undefined)
        check(Number.isInteger(row[extra])&&row[extra]>=0&&row[extra]<=2147483647,'Enter a whole number from 0 to 2147483647 for '+label.toLowerCase()+'.');
    }
  }
  check(Object.keys(patch).every(k=>allowed.has(k)),'Unknown rule field.');
}

// Direct creation accepts only fields that the wizard itself can construct.
export function validateNewRules(key,rows){
  check(['headers','parameters','filetypes','cookies','violations'].includes(key)&&
    Array.isArray(rows)&&rows.length>0&&rows.length<=256,'Check the new '+key+' collection.');
  const used=new Set();
  for(const item of rows){
    check(object(item),'Invalid rule.');
    const row=newRow(key,item.name,{});
    const identity=normalize(key,item.name,{});
    check(!used.has(identity),'Duplicate '+key+' rule.');
    used.add(identity);
    const patch={...item};
    for(const [field,v] of Object.entries(row)){
      check(item[field]===v,'Use a wizard-defined '+key+' rule.');
      delete patch[field];
    }
    check(Object.keys(patch).length,'Choose an explicit setting for each rule.');
    applyRulePatch(key,row,patch);
  }
}
export function validateURLFlags(flags){
  applyRulePatch('urls',{},flags);
}

// Only change displayed properties. Unset removes an override, never the declaration.
export function changeRule(doc,key,index,name,patch){
  check(Object.hasOwn(groups,key)&&Number.isInteger(index)&&index>=-1,'Invalid rule selection.');
  return edit(doc,p=>{
    if(key==='violations'){
      if(p['blocking-settings']===undefined)p['blocking-settings']={};
      check(object(p['blocking-settings'])&&!('$ref' in p['blocking-settings']),'Resolve blocking settings in Advanced tools.');
    }
    const parent=key==='violations'?p['blocking-settings']:p;
    if(parent[key]===undefined)parent[key]=[];
    const rows=parent[key];
    check(Array.isArray(rows),'Resolve the referenced list in Advanced tools.');
    const row=index===-1?newRow(key,name,p):rows[index];
    check(validRow(key,row),'Choose an editable declaration.');
    applyRulePatch(key,row,patch);
    if(index===-1){
      check(groups[key][2].some(([k])=>row[k]!==undefined),'Choose at least one explicit setting.');
      rows.push(row);
    }
  });
}

export function rulesPanel({doc,panel,button,field,el,onSave,beforeEdit}){
  const group=field(panel,'Protection area',el('select'));
  const tools=el('div');tools.className='actions';
  const results=el('div'),hint=el('p');
  const search=field(panel,'Find a declaration',el('input'));search.type='search';
  for(const [key,[label]] of Object.entries(groups))group.add(new Option(label+' · '+list(getRows(doc.policy,key)).length,key));
  panel.append(hint,tools,results);
  function form(key,index){
    doc=beforeEdit();
    const row=index<0?{}:getRows(doc.policy,key)[index];
    const dialog=el('dialog');dialog.className='ruleDialog';dialog.setAttribute('aria-labelledby','ruleTitle');
    const title=el('h2',groups[key][0]);title.id='ruleTitle';
    dialog.append(title,el('p',groups[key][1]));
    let name;
    if(index<0){
      name=field(dialog,key==='violations'?'Violation':'Name',el(key==='violations'?'select':'input'));
      if(key==='violations'){
        name.setAttribute('aria-label','Violation');
        const used=new Set(list(getRows(doc.policy,key)).map(v=>v?.name));
        for(const code of violationNames)if(!used.has(code))name.add(new Option(code,code));
      }
    }else dialog.append(el('strong',display(row.name??row.signatureId)));
    if(key==='violations'&&doc.policy.enforcementMode!=='blocking')dialog.append(el('p','The current policy has no explicit blocking mode. Block flags alone do not enable blocking.'));
    const grid=el('div');grid.className='two';dialog.append(grid);
    const patch={};
    for(const [k,label,extra] of groups[key][2]){
      const select=field(grid,label,el('select'));
      select.dataset.rule=k;
      select.add(new Option('Inherit',''));
      const values=Array.isArray(extra)?extra:[true,false];
      for(const v of values)select.add(new Option(v===true?'Yes':v===false?'No':v,String(v)));
      if(row[k]!==undefined&&!values.includes(row[k]))select.add(new Option('Keep original','keep'));
      select.value=row[k]===undefined?'':values.includes(row[k])?String(row[k]):'keep';
      select.onchange=()=>{
        if(select.value==='keep')delete patch[k];
        else patch[k]=values.find(x=>String(x)===select.value);
      };
      if(typeof extra==='string'){
        const input=field(grid,label+' · maximum',el('input'));
        Object.assign(input,{type:'number',min:0,max:2147483647,step:1,value:row[extra]??''});
        input.dataset.rule=extra;
        input.oninput=()=>{patch[extra]=input.value===''?undefined:input.valueAsNumber};
      }
    }
    const error=el('p');error.className='bad';error.setAttribute('role','alert');
    const actions=el('div');actions.className='actions';
    actions.append(button('Cancel',()=>dialog.close()),button('Save rule',()=>{
      try{
        const next=changeRule(doc,key,index,name?.value.trim(),patch);
        dialog.close();onSave(next,key);
      }catch(e){error.textContent=e.message}
    },'primary'));
    dialog.append(el('p','Inherit removes the explicit setting. Confirm defaults and violation actions on the target BIG-IP.'),error,actions);
    panel.append(dialog);dialog.onclose=()=>dialog.remove();dialog.showModal();
  }
  function render(){
    const key=group.value,rows=getRows(doc.policy,key);
    tools.replaceChildren();results.replaceChildren();
    hint.textContent=groups[key][1];
    if(rows!==undefined&&!Array.isArray(rows)){results.append(el('p','This list uses a reference. Review it in Advanced tools.'));return}
    if(!['signatures','signature-sets'].includes(key))tools.append(button('Add rule',()=>form(key,-1)));
    const q=search.value.trim().toLowerCase();
    let count=0;
    for(const [i,row] of list(rows).entries()){
      if(!validRow(key,row))continue;
      const label=[row.name,row.signatureId,row.protocol,row.method,row.type].filter(v=>v!==undefined).map(display).join(' · ');
      if(!label.toLowerCase().includes(q)||++count>20)continue;
      const line=el('div');line.className='guideLine';
      line.append(el('b',label),button('Edit rule',()=>form(key,i)));results.append(line);
    }
    tools.append(el('span',Math.min(20,count)+' of '+count+' editable matches'));
  }
  group.onchange=()=>{search.value='';render()};search.oninput=render;
  render();
  return key=>{group.value=key;render()};
}
