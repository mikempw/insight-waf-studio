import {fields} from './catalog.mjs';
import {check} from './policy.mjs';
export const list=x=>Array.isArray(x)?x:[];
export const object=x=>x!==null && typeof x==='object' && !Array.isArray(x) && !JSON.isRawJSON?.(x);
export const pretty=x=>JSON.stringify(x,null,2);
export const limit=16*1024*1024;
export const bytes=s=>new TextEncoder().encode(s).length;
export async function read(file,max=limit){
  check(file && file.size<=max,'Choose a smaller UTF-8 file. Limit '+Math.floor(max/1024)+' KiB.');
  try{return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer())}
  catch{throw Error('Cannot read UTF-8 text. Check the file and its encoding.')}
}
// Keep noncanonical number tokens exact, including large identifiers.
// Reject duplicate members before an editor can overwrite an earlier value.
export function parse(text){
  check(typeof text==='string' && text.length<=limit && bytes(text)<=limit,'JSON exceeds 16 MiB.');
  const lex=/[ \t\n\r]*("(?:\\(?:["\\/bfnrt]|u[\da-fA-F]{4})|[^"\\\u0000-\u001f])*"|[{}\[\],:]|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/y;
  let at=text.startsWith('\uFEFF')?1:0,count=0;
  function next(){
    lex.lastIndex=at;
    const m=lex.exec(text);
    check(m,'Invalid JSON near character '+at);
    at=lex.lastIndex;
    return m[1];
  }
  function value(t,depth){
    check(depth<120 && ++count<=400000,'JSON is too deeply nested or too complex.');
    if(t!=='[' && t!=='{'){
      check(!/^[,\]:}]$/.test(t),'Expected a JSON value near character '+at);
      const v=JSON.parse(t);
      if(typeof v==='number' && String(v)!==t){
        check(JSON.rawJSON,'Use a browser with lossless JSON support for these numbers.');
        return JSON.rawJSON(t);
      }
      return v;
    }
    const array=t==='[', obj=array?[]:Object.create(null), end=array?']':'}';
    let token=next();
    if(token===end)return obj;
    for(;;){
      if(array)obj.push(value(token,depth+1));
      else{
        check(token[0]==='"' && next()===':','Expected a field name and colon near character '+at);
        const k=JSON.parse(token);
        check(!Object.hasOwn(obj,k),'Duplicate JSON key near character '+at);
        obj[k]=value(next(),depth+1);
      }
      token=next();
      if(token===end)return obj;
      check(token===',','Missing comma near character '+at);
      token=next();
    }
  }
  const out=value(next(),0);
  check(/^[ \t\r\n]*$/.test(text.slice(at)),'Unexpected data after JSON.');
  return out;
}
export function documentOf(raw){
  const root=parse(raw), policy=object(root)&&Object.hasOwn(root,'policy')?root.policy:root;
  check(object(policy)&&typeof policy.name==='string'&&policy.name.trim() &&
    (['template','enforcementMode','blocking-settings','urls','fullPath','type','json-profiles'].some(k=>Object.hasOwn(policy,k))||
     ['headers','parameters','filetypes','cookies','signatures','signature-sets'].some(k=>Array.isArray(policy[k]))),
    'Select a named declarative BIG-IP policy. Use BIG-IP import for XML.');
  return {root,policy,raw};
}
export function atPath(obj,path){
  for(const key of path){
    check((object(obj)||Array.isArray(obj)) && Object.hasOwn(obj,key),'This field no longer exists.');
    obj=obj[key];
  }
  return obj;
}
export function edit(doc,fn){
  const copy=documentOf(doc.raw);
  fn(copy.policy,copy.root);
  const out=JSON.stringify(copy.root);
  if(out===JSON.stringify(doc.root))return doc;
  const formatted=out.length<2000000?pretty(copy.root):out;
  const result=(doc.raw.startsWith('\uFEFF')?'\uFEFF':'')+(bytes(formatted)<limit?formatted:out);
  return documentOf(result);
}
export function update(doc,path,value,remove=false){
  return edit(doc,(p,root)=>{
    if(!path.length){
      check(!remove&&object(value),'Expected a policy object.');
      if(root!==p)root.policy=value;
      else {for(const k of Object.keys(p))delete p[k];Object.assign(p,value)}
      return;
    }
    const parent=atPath(p,path.slice(0,-1)),key=path.at(-1);
    check(object(parent)||Array.isArray(parent),'Select an object or list.');
    if(Array.isArray(parent))check(Number.isInteger(key)&&key>=0&&key<=parent.length,'Invalid list index.');
    if(remove){
      check(Object.hasOwn(parent,key),'Already removed.');
      if(Array.isArray(parent))parent.splice(key,1);
      else delete parent[key];
    }else parent[key]=value;
  });
}
export function reorder(doc,path,offset){
  return edit(doc,p=>{
    const a=atPath(p,path.slice(0,-1)), i=path.at(-1);
    check(Array.isArray(a)&&Number.isInteger(i)&&Object.hasOwn(a,i)&&Object.hasOwn(a,i+offset),'Cannot move this row.');
    [a[i],a[i+offset]]=[a[i+offset],a[i]];
    if(path.at(-2)==='urlContentProfiles'){
      check(a.every(object),'Invalid header rule.');
      check(a.every((r,i)=>r.headerOrder!=='default'||i===a.length-1),'Keep the default rule last.');
      a.forEach((r,i)=>{if(r.headerOrder!=='default')r.headerOrder=i+1});
    }
  });
}
export const rootSpec={fields,needs:['name','template']};
export function primary(spec){
  if(spec?.target && Object.hasOwn(fields,spec.target))return primary(fields[spec.target])?.list||'any';
  return spec?.options?.[0]??spec??'any';
}
export function specAt(path){
  let spec=rootSpec;
  for(const k of path){
    const d=primary(spec);
    spec=typeof k==='number'?d.list:d.fields&&Object.hasOwn(d.fields,k)?d.fields[k]:undefined;
  }
  return spec;
}
export function kind(spec){
  const s=primary(spec);
  return s.fields?'object':s.list?'array':s.choices?typeof s.choices[0]:s.kind||s;
}
export function accepts(s,v){
  if(!s||s==='any')return true;
  if(s.options)return s.options.some(x=>accepts(x,v));
  if(s.target==='external')return object(v)&&typeof v.$ref==='string';
  if(s.choices)return s.choices.includes(v);
  const t=kind(s);
  if(t==='array')return Array.isArray(v);
  if(t==='object')return object(v);
  if(t==='any')return true;
  const n=JSON.isRawJSON?.(v)?Number(v.rawJSON):v;
  if(['number','integer'].includes(t))return Number.isFinite(n)&&(t!=='integer'||Number.isInteger(n))&&n>=(s.min??-Infinity)&&n<=(s.max??Infinity);
  return typeof v===t;
}
export function changes(before,after){
  const rows=[];
  function walk(a,b,path){
    if(a===b||rows.length>=501)return;
    if((object(a)&&object(b))||(Array.isArray(a)&&Array.isArray(b))){
      for(const k of new Set([...Object.keys(a),...Object.keys(b)])){
        if(rows.length>=501)break;
        walk(Object.hasOwn(a,k)?a[k]:undefined,Object.hasOwn(b,k)?b[k]:undefined,[...path,Array.isArray(b)?Number(k):k]);
      }
    }else if(JSON.stringify(a)!==JSON.stringify(b)){
      rows.push({path,change:a===undefined?'Added':b===undefined?'Removed':'Modified',before:a,after:b});
    }
  }
  walk(before,after,[]);
  return rows;
}
export function profileFiles(profile,p){
  const pool=new Map();
  for(const f of list(p['json-validation-files']).filter(object)){
    check(!pool.has(f.fileName),'Duplicate schema file.');
    pool.set(f.fileName,f);
  }
  return list(profile.validationFiles).map(row=>{
    let f=row?.jsonValidationFile;
    if(f?.contents===undefined && pool.has(f?.fileName))f=pool.get(f.fileName);
    check(f?.fileName && typeof f.contents==='string' && !f.isBase64,'A schema is external, encoded or missing. Supply local UTF-8 JSON.');
    return {name:f.fileName,primary:row.isPrimary===true,data:parse(f.contents)};
  });
}
export function schemas(files){
  check(files.length>0&&files.length<=32,'Select 1–32 schema files.');
  const map=new Map(files.map(f=>[f.name,f.data]));
  check(map.size===files.length && files.filter(f=>f.primary).length===1,'Use unique file names and exactly one primary schema.');
  function resolve(ref,source){
    check(typeof ref==='string'&&ref.length<2048,'Invalid schema reference.');
    const [name,part='',extra]=ref.split('#');
    const file=name.replace(/^\.\//,'')||source;
    check(extra===undefined && map.has(file) && (!part||part.startsWith('/')),'Unresolved schema reference. Include all referenced files with local names.');
    const path=part?decodeURIComponent(part).slice(1).split('/').map(s=>s.replaceAll('~1','/').replaceAll('~0','~')):[];
    const data=atPath(map.get(file),path);
    check(object(data)||typeof data==='boolean','Invalid schema reference target.');
    return {file,data};
  }
  function scan(x,name){
    if(!object(x)&&!Array.isArray(x))return;
    if(Object.hasOwn(x,'$ref'))resolve(x.$ref,name);
    for(const v of Object.values(x))scan(v,name);
  }
  for(const f of files){
    check(typeof f.name==='string'&&/^[\w-][\w.-]{0,149}$/.test(f.name)&&object(f.data),'Use simple file names and a JSON object per schema.');
    scan(f.data,f.name);
  }
  return {main:files.find(f=>f.primary),resolve};
}
export function addSchemas(doc,i,inputs){
  const files=inputs.map((f,n)=>({name:f.name,primary:n===0,data:parse(f.text)}));
  schemas(files);
  return edit(doc,p=>{
    const x=atPath(p,['json-profiles',i]);
    x.validationFiles=inputs.map(({name,text},n)=>({isPrimary:n===0,jsonValidationFile:{fileName:name,contents:text,isBase64:false}}));
    x.handleJsonValuesAsParameters=false;
    x.hasValidationFiles=true;
  });
}
export function bind(doc,{profile,target,name,protocol,method='*',header='Content-Type',pattern='*json*'}){
  check(['urls','parameters','websocket-urls'].includes(target),'Choose a binding type.');
  check(name && name.length<=512 && (target==='parameters'||name.startsWith('/')||name==='*'),'Enter a path, wildcard or parameter.');
  return edit(doc,p=>{
    check(list(p['json-profiles']).some(r=>r?.name===profile&&r.$action!=='delete'),'Select a JSON profile.');
    const a=p[target]??=[];
    check(Array.isArray(a),'Resolve the external collection first.');
    if(target==='parameters')protocol=undefined;
    if(target!=='urls')method='*';
    const matches=a.filter(x=>x?.name===name && (!protocol||!x.protocol||x.protocol===protocol) && (x.method||'*')===method);
    check(matches.length<2,'Multiple matching objects. Select an individual object in the inspector.');
    let row=matches[0];
    if(!row){
      row={name,type:/[*?[]/.test(name)?'wildcard':'explicit'};
      a.push(row);
      if(protocol)row.protocol=protocol;
      if(method!=='*')row.method=method;
      if(target==='parameters')row.level='global';
    }
    check(row.$action!=='delete' && row.isAllowed!==false,'Select an allowed entity.');
    if(target==='urls'){
      check(/^[\w-]{1,100}$/.test(header)&&pattern.length>0&&pattern.length<=256,'Provide a valid header and match pattern.');
      const rules=row.urlContentProfiles??=[];
      check(Array.isArray(rules)&&rules.every(object),'Inspect existing header rules first.');
      check(!rules.some(x=>x.headerName?.toLowerCase()===header.toLowerCase()&&x.headerValue===pattern),'That header rule already exists. Edit it in the inspector.');
      check(rules.every((x,i)=>x.headerOrder===undefined||Number(x.headerOrder)===i+1||x.headerOrder==='default'&&i===rules.length-1),'Review existing rule order before adding this binding.');
      const i=rules.at(-1)?.headerOrder==='default'?rules.length-1:rules.length;
      rules.splice(i,0,{headerName:header,headerValue:pattern,headerOrder:i+1,type:'json',contentProfile:{name:profile}});
    }else if(target==='parameters'){
      check(!row.contentProfile&&(!row.valueType||row.valueType==='json'),'Edit this existing parameter explicitly before changing its type.');
      row.valueType='json';row.contentProfile={contentProfile:{name:profile}};
    }else{
      check(!row.jsonProfile,'This WebSocket already has a profile. Edit it in the inspector.');
      row.checkPayload=true;row.allowJsonMessage=true;row.jsonProfile={name:profile};
    }
  });
}
export function inspect(p){
  const findings=[];
  const add=(level,path,text)=>{if(findings.length<201)findings.push({level,path,text})};
  function walk(v,s,path){
    if(findings.length>=201)return;
    if(!s){add('Review',path,'Outside the 17.1 field index. Retained for target-version review.');return}
    if(!accepts(s,v)){add('Check',path,'Review the value type, range or available choices.');return}
    if(object(v)&&Object.hasOwn(v,'$ref')){add('Review',path,'External reference retained. Its contents were not fetched.');return}
    const def=primary(s);
    if(path.at(-1)==='defenseAttributes'&&object(v)){
      for(const [key,value] of Object.entries(v)){
        if(key.startsWith('maximum')&&value!=='any'&&(!['number','string'].includes(typeof value)||!/^\d+$/.test(value)||Number(value)>2147483647))
          add('Check',path,'Use a valid nonnegative limit or any.');
      }
    }
    if(def.fields&&object(v)){
      for(const k of def.needs||[])if(!Object.hasOwn(v,k)||v[k]==='')add('Check',path,'Missing '+k);
      for(const k of Object.keys(v))walk(v[k],Object.hasOwn(def.fields,k)?def.fields[k]:null,[...path,k]);
    }else if(Array.isArray(v)&&def.list)v.forEach((x,i)=>walk(x,def.list,[...path,i]));
  }
  const refs=new Map(),used=new Set();
  for(const [i,x] of list(p['json-profiles']).entries()){
    if(!object(x)||x.$action==='delete')continue;
    const path=['json-profiles',i];
    if(refs.has(x.name))add('Check',path,'Duplicate JSON profile name.');
    refs.set(x.name,i);
    if(x.hasValidationFiles||x.validationFiles?.length){
      if(x.handleJsonValuesAsParameters)add('Check',path,'Schema validation conflicts with Parse parameters.');
      try{schemas(profileFiles(x,p))}catch{add('Check',path,'Check the primary schema, references and attached files.')}
    }
    if(x.handleJsonValuesAsParameters&&['signatureOverrides','metacharOverrides','sensitiveData'].some(k=>x[k]?.length))
      add('Review',path,'Review parameter-level settings. Profile overrides may be inactive during parameter parsing.');
    if(!x.defenseAttributes||Object.values(x.defenseAttributes).includes('any'))add('Review',path,'Review inherited or unrestricted JSON limits.');
    if(x.attackSignaturesCheck===false)add('Review',path,'Profile signature checks are disabled.');
  }
  function ref(name,path){
    if(name==='Default'&&!refs.has(name))add('Review',path,'Confirm the inherited Default profile on BIG-IP.');
    else if(!name||!refs.has(name))add('Check',path,'JSON profile is missing from this document.');
    else used.add(name);
  }
  list(p.urls).forEach((u,i)=>{
    if(!object(u)||u.$action==='delete')return;
    const rules=list(u.urlContentProfiles),seen=new Set();
    if(typeof u.name==='string'&&/^\/api(?:\/|$)/i.test(u.name)&&!rules.some(r=>r?.type==='json'))add('Review',['urls',i],'API path has no explicit JSON rule. Confirm intended content and inheritance.');
    rules.forEach((r,j)=>{
      if(!object(r))return;
      const path=['urls',i,'urlContentProfiles',j],key=JSON.stringify([(typeof r.headerName==='string'?r.headerName:'').toLowerCase(),r.headerValue]);
      if(seen.has(key))add('Check',path,'Repeated header condition. Review rule order.');
      seen.add(key);
      if(r.type==='json')ref(r.contentProfile?.name,path);
      if(r.headerOrder!=null && !(r.headerOrder==='default'?j===rules.length-1:['number','string'].includes(typeof r.headerOrder)&&Number(r.headerOrder)===j+1))add('Review',path,'Confirm header order against list order.');
    });
  });
  list(p.parameters).forEach((r,i)=>{if(r?.valueType==='json')ref(r.contentProfile?.contentProfile?.name,['parameters',i])});
  list(p['websocket-urls']).forEach((r,i)=>{
    if(r?.allowJsonMessage){
      if(!r.checkPayload)add('Check',['websocket-urls',i],'JSON messages allowed without explicit payload checking.');
      ref(r.jsonProfile?.name,['websocket-urls',i]);
    }
  });
  for(const [name,i] of refs)if(!used.has(name))add('Review',['json-profiles',i],'No explicit JSON binding found.');
  if(refs.size)for(const name of ['VIOL_JSON_MALFORMED','VIOL_JSON_FORMAT','VIOL_JSON_SCHEMA']){
    if(!list(p['blocking-settings']?.violations).some(x=>x?.name===name&&x.block===true))add('Review',['blocking-settings'],name+' has no explicit block flag set to true.');
  }
  walk(p,rootSpec,[]);
  return findings;
}
