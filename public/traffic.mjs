// Local, bounded policy checks. No request URL is ever used as a destination.
import {documentOf,object,list,parse,bytes,schemas,profileFiles} from './document.mjs';
import {classifyLocal,summarize} from './comparison.mjs';
import {check} from './policy.mjs';
const unsupported=()=>{throw Error('Needs appliance review')};
export const example=JSON.stringify([
  {method:'POST',path:'/api/orders',contentType:'application/json',body:{items:[1,2]}},
  {method:'POST',path:'/api/orders',contentType:'application/json',body:{items:[1,2,3,4]}},
  {method:'POST',path:'/api/orders',contentType:'application/json',body:'{"items":'},
  {method:'POST',path:'/api/other',contentType:'application/json',body:{}}
],null,2);
export function samplePolicy(n){
  return JSON.stringify({policy:{name:'orders',enforcementMode:'blocking',template:{name:'POLICY_TEMPLATE_FUNDAMENTAL'},
    'blocking-settings':{violations:['VIOL_JSON_FORMAT','VIOL_JSON_MALFORMED','VIOL_JSON_SCHEMA'].map(name=>({name,alarm:true,block:true}))},
    'json-profiles':[{name:'Orders',defenseAttributes:{maximumArrayLength:n}}],
    urls:[{name:'/api/orders',protocol:'https',type:'explicit',urlContentProfiles:[
      {headerName:'Content-Type',headerValue:'*json*',type:'json',contentProfile:{name:'Orders'},headerOrder:1}]}]
  }},null,2);
}
export function capture(raw){
  check(typeof raw==='string'&&bytes(raw)<=8388608,'Use a HAR, JSON array or NDJSON file up to 8 MiB.');
  let rows;
  try{
    const d=parse(raw);
    rows=Array.isArray(d)?d:d?.log?.entries??[d];
  }catch{
    try{
      rows=[];
      for(const line of raw.matchAll(/[^\n]+/g)){
        if(!line[0].trim())continue;
        check(rows.length<2000,'Too many requests');
        rows.push(parse(line[0]));
      }
    }catch{throw Error('Invalid capture. Use HAR, a JSON array or one request per line. Limit 2,000 requests.')}
  }
  check(Array.isArray(rows)&&rows.length>0&&rows.length<=2000,'Choose a capture with 1–2,000 requests.');
  return rows.map((row,i)=>{
    try{
      const r=row?.request??row;
      const method=r.method.toUpperCase();
      if(!/^(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS)$/.test(method))unsupported();
      const target=r.url??r.path;
      if(typeof target!=='string'||target.length>8192||/[\s\\]/.test(target))unsupported();
      const m=/^(?:(https?):\/\/[^/?#]+)?(\/[^?#]*)?(?:[?#].*)?$/i.exec(target);
      if(!m||(!m[1]&&!m[2]))unsupported();
      const path=m[2]||'/';
      if(path.length>1024||path.includes('%')||path.includes('//')||/\/\.{1,2}(?:\/|$)/.test(path))unsupported();
      if(r.headers!==undefined&&(!Array.isArray(r.headers)||r.headers.length>512))unsupported();
      const headerCounts=new Map();
      for(const h of list(r.headers)){
        if(!h||typeof h.name!=='string'||!h.name||typeof h.value!=='string')unsupported();
        const k=h.name.toLowerCase();
        headerCounts.set(k,(headerCounts.get(k)||0)+1);
      }
      const query=target.split('#',1)[0].split('?').slice(1).join('?');
      const headers=list(r.headers).filter(h=>String(h?.name).toLowerCase()==='content-type');
      if(headers.length>1||r.postData?.encoding||r.postData?.params)unsupported();
      const contentType=headers[0]?.value??r.contentType??r.postData?.mimeType??'';
      if(contentType&&!headers.length)headerCounts.set('content-type',1);
      if(typeof contentType!=='string'||contentType.length>256)unsupported();
      const body=r.postData?.text??(typeof r.body==='string'?r.body:JSON.stringify(r.body));
      if(body!==undefined&&(typeof body!=='string'||bytes(body)>262144))unsupported();
      const protocol=(m[1]||r.protocol||'https').toLowerCase();
      if(!['http','https'].includes(protocol))unsupported();
      return {id:i+1,method,path,protocol,contentType,body,query,headerCounts,headersKnown:Array.isArray(r.headers)};
    }catch{return {id:i+1,invalid:true}}
  });
}
// Linear-space wildcard matching with bounded work. Ambiguous expressions are left for BIG-IP.
function match(pattern,text){
  if(typeof pattern!=='string'||pattern.length>512||/[\[\]\\]/.test(pattern))unsupported();
  let i=0,j=0,last=-1,start=0;
  while(i<text.length){
    if(pattern[j]==='*'){last=j++;start=i}
    else if(pattern[j]==='?'||pattern[j]===text[i]){i++;j++}
    else if(last>=0){i=++start;j=last+1}
    else return false;
  }
  while(pattern[j]==='*')j++;
  return j===pattern.length;
}
// Keep every duplicate. Undefined case behavior still requires appliance review
// when a different spelling matches after folding. Wildcards always need checking.
function indexPolicy(p){
  const urls=new Map(),patterns=[],violations=new Map(),profiles=new Map();
  const key=name=>p.caseInsensitive===undefined||p.caseInsensitive?name.toLowerCase():name;
  function add(map,k,value){
    if(!map.has(k))map.set(k,[]);
    map.get(k).push(value);
  }
  for(const rule of list(p['blocking-settings']?.violations))if(rule?.name)add(violations,rule.name,rule);
  for(const profile of list(p['json-profiles']))if(profile?.name&&!profile.$action)add(profiles,profile.name,profile);
  for(const u of list(p.urls)){
    if(!object(u)||u.$ref||typeof u.name!=='string'||(u.type!==undefined&&!['explicit','wildcard'].includes(u.type)))return null;
    if(u.type==='wildcard'||!u.type&&/[*?]/.test(u.name))patterns.push(u);
    else add(urls,key(u.name),u);
  }
  return {urls,patterns,key,profiles,violations,params:list(p.parameters).filter(x=>x?.parameterLocation==='query')};
}
function findProfile(p,r,checks,index){
  const exact=[],wild=[];
  const path=p.caseInsensitive?r.path.toLowerCase():r.path;
  for(const group of [index.urls.get(index.key(r.path))||[],index.patterns])for(const u of group){
    if(u.protocol&&u.protocol!==r.protocol)continue;
    if(u.method&&u.method!=='*'&&u.method!==r.method)continue;
    if(p.caseInsensitive===undefined&&u.name!==r.path&&u.name.toLowerCase()===r.path.toLowerCase())unsupported();
    const name=p.caseInsensitive?u.name.toLowerCase():u.name;
    if(group===index.patterns){
      if(match(name,path)){
        if(u.wildcardIncludesSlash!==true&&path.slice(name.search(/[*?]/)).includes('/'))unsupported();
        wild.push(u);
      }
    }else if(name===path)exact.push(u);
  }
  const hits=exact.length?exact:wild;
  if(hits.length!==1)return {reason:hits.length?'Ambiguous URL':'No explicit URL match'};
  const u=hits[0];
  if(u.$action||u.performStaging||u.methodsOverrideOnUrlCheck)unsupported();
  if(typeof u.isAllowed==='boolean')checks.test(!u.isAllowed,'VIOL_URL');
  if(u.mandatoryBody===true&&r.method==='POST'){
    if(r.body===undefined)unsupported();
    checks.test(!r.body.length,'VIOL_MANDATORY_REQUEST_BODY');
  }
  if(u.isAllowed===false)return {reason:'URL denied'};
  const rules=list(u.urlContentProfiles);
  for(const [i,rule] of rules.entries()){
    if(!object(rule))unsupported();
    const fallback=rule.headerOrder==='default';
    if(fallback?i!==rules.length-1:rule.headerOrder!==undefined&&Number(rule.headerOrder)!==i+1)unsupported();
    if(!fallback){
      if(rule.headerName?.toLowerCase()!=='content-type')unsupported();
      if(!match(rule.headerValue,r.contentType))continue;
    }
    if(rule.type!=='json'||rule.decodeValueAsBase64==='required')return {reason:'Other body handling'};
    const profiles=index.profiles.get(rule.contentProfile?.name)||[];
    return profiles.length===1?{profile:profiles[0]}:{reason:'Missing or inherited profile'};
  }
  return {reason:rules.length?'No matching JSON rule':'No body rule'};
}
function measure(value){
  let depth=0,array=0,longest=0;
  function visit(x,d){
    if(object(x)||Array.isArray(x)){
      depth=Math.max(depth,d);
      if(Array.isArray(x))array=Math.max(array,x.length);
      for(const item of Object.values(x))visit(item,d+1);
    }else if(typeof x==='string')longest=Math.max(longest,bytes(x));
  }
  visit(value,1);
  return {maximumArrayLength:array,maximumStructureDepth:depth,maximumValueLength:longest};
}
const keywords=new Set(['$ref','$schema','title','description','default','examples','definitions','$defs','type','required','properties','additionalProperties','items','minItems','maxItems','minLength','maxLength','minimum','maximum','enum','const','minProperties','maxProperties']);
function validate(set,data){
  let left=30000;
  function visit(s,file,v,d){
    if(--left<0||d>80)unsupported();
    if(typeof s==='boolean')return s;
    if(!object(s)||Object.keys(s).some(k=>!keywords.has(k)))unsupported();
    if(s.$ref!==undefined){
      if(Object.keys(s).some(k=>!['$ref','$defs','definitions','description','title','$schema'].includes(k)))unsupported();
      const ref=set.resolve(s.$ref,file);return visit(ref.data,ref.file,v,d+1);
    }
    if(JSON.isRawJSON?.(v))unsupported();
    const type=v===null?'null':Array.isArray(v)?'array':typeof v;
    if(s.type!==undefined){
      const types=Array.isArray(s.type)?s.type:[s.type];
      if(!types.length||types.some(t=>!['object','array','boolean','integer','number','string','null'].includes(t)))unsupported();
      if(!types.includes(type)&&!(types.includes('integer')&&Number.isInteger(v)))return false;
    }
    if(s.enum!==undefined||Object.hasOwn(s,'const')){
      if(object(v)||Array.isArray(v))unsupported();
      if(s.enum!==undefined&&(!Array.isArray(s.enum)||!s.enum.includes(v)))return false;
      if(Object.hasOwn(s,'const')&&v!==s.const)return false;
    }
    function bounds(n,low,high){
      if([s[low],s[high]].some(x=>x!==undefined&&!Number.isFinite(x)))unsupported();
      return n>=(s[low]??-Infinity)&&n<=(s[high]??Infinity);
    }
    if(type==='object'){
      if(!bounds(Object.keys(v).length,'minProperties','maxProperties'))return false;
      if(s.required!==undefined){
        if(!Array.isArray(s.required)||s.required.some(k=>typeof k!=='string'))unsupported();
        if(s.required.some(k=>!Object.hasOwn(v,k)))return false;
      }
      if(s.properties!==undefined&&!object(s.properties))unsupported();
      for(const [k,x] of Object.entries(v)){
        const child=Object.hasOwn(s.properties??{},k)?s.properties[k]:s.additionalProperties;
        if(child!==undefined&&!visit(child,file,x,d+1))return false;
      }
    }
    if(type==='array'&&(!bounds(v.length,'minItems','maxItems')||s.items!==undefined&&!v.every(x=>visit(s.items,file,x,d+1))))return false;
    if(type==='string'&&!bounds([...v].length,'minLength','maxLength'))return false;
    if(type==='number'&&!bounds(v,'minimum','maximum'))return false;
    return true;
  }
  return visit(set.main.data,set.main.name,data,0);
}
function requestChecks(p,r,params){
  const hits=new Set(),tested=new Set(),triggers=new Set();
  function test(tripped,violation,field=violation){
    tested.add(field);
    if(tripped){hits.add(violation);triggers.add(field)}
  }
  const named=(group,key)=>{
    if(!object(group)||group.$ref||group.$action||typeof group.name!=='string'||group.type==='wildcard'||/[*?]/.test(group.name))unsupported();
    return key==='headers'||p.caseInsensitive===true?group.name.toLowerCase():group.name;
  };
  const seen=new Set();
  for(const h of list(p.headers)){
    if(!h?.mandatory&&h?.allowRepeatedOccurrences!==false)continue;
    const name=named(h,'headers');
    if(seen.has(name)||!r.headersKnown)unsupported();
    seen.add(name);
    const count=r.headerCounts.get(name)||0;
    if(h.mandatory===true)test(!count,'VIOL_MANDATORY_HEADER');
    if(h.allowRepeatedOccurrences===false)test(count>1,'VIOL_HEADER_REPEATED');
  }
  if(params.length){
    if(/[^\x21-\x7e]|[%+;]/.test(r.query))unsupported();
    const values=new Map();
    for(const pair of r.query?r.query.split('&'):[]){
      const pos=pair.indexOf('=');
      if(pos<1)unsupported();
      const key=pair.slice(0,pos),name=p.caseInsensitive?key.toLowerCase():key;
      if(!values.has(name))values.set(name,[]);
      values.get(name).push(pair.slice(pos+1));
    }
    seen.clear();
    for(const param of params){
      const name=named(param,'parameters');
      if(seen.has(name)||param.level!=='global'||param.performStaging||param.isBase64||!['user-input',undefined].includes(param.valueType))unsupported();
      seen.add(name);
      const data=values.get(name)||[];
      if(param.allowRepeatedParameterName===false)test(data.length>1,'VIOL_PARAMETER_REPEATED');
      if(param.allowEmptyValue===false)test(data.includes(''),'VIOL_PARAMETER_EMPTY_VALUE');
      if(param.checkMaxValueLength===true){
        if(!Number.isSafeInteger(param.maximumLength)||param.maximumLength<0)unsupported();
        test(data.some(v=>bytes(v)>param.maximumLength),'VIOL_PARAMETER_VALUE_LENGTH');
      }
    }
  }
  if(list(p.filetypes).length){
    const ext=/\.([a-zA-Z0-9_-]+)$/.exec(r.path)?.[1];
    const rows=list(p.filetypes).filter(f=>typeof f?.name==='string'&&ext&&
      (p.caseInsensitive?f.name.toLowerCase()===ext.toLowerCase():f.name===ext));
    if(rows.length>1)unsupported();
    const f=rows[0];
    if(f){
      named(f,'filetypes');
      if(f.performStaging)unsupported();
      if(typeof f.allowed==='boolean')test(!f.allowed,'VIOL_FILETYPE');
      if(f.allowed!==false)for(const [key,text,code] of [
        ['Url',r.path,'VIOL_URL_LENGTH'],['QueryString',r.query,'VIOL_QUERY_STRING_LENGTH'],
        ['PostData',r.body,'VIOL_POST_DATA_LENGTH']]){
        if(!f['check'+key+'Length']||key==='PostData'&&r.method!=='POST')continue;
        const max=f[key[0].toLowerCase()+key.slice(1)+'Length'];
        if(typeof text!=='string'||!Number.isSafeInteger(max)||max<0)unsupported();
        test(bytes(text)>max,code);
      }
    }else if(list(p.filetypes).some(x=>x?.type==='wildcard'||x?.$ref))unsupported();
  }
  return {test,hits,tested,triggers};
}
function evaluator(p,paired){
  const cache=new Map(),index=indexPolicy(p);
  return r=>{
    const unknown=reason=>({result:'Review',reason});
    if(r.invalid)return unknown('Missing or unsupported request data');
    try{
      if(!index)unsupported();
      const checks=requestChecks(p,r,index.params);
      const {profile,reason}=findProfile(p,r,checks,index);
      if(!profile){
        if(reason==='Ambiguous URL'||reason==='Other body handling'||reason==='Missing or inherited profile'||reason==='No matching JSON rule')return unknown(reason);
        if(!checks.tested.size&&!paired)return unknown(reason);
        if(reason==='No explicit URL match'&&list(p.urls).length&&!checks.hits.size)return unknown(reason);
      }else{
        if(typeof r.body!=='string')return unknown('Request body unavailable');
        const limits=profile.defenseAttributes??{};
        if(!object(limits)||Object.keys(limits).some(k=>!['maximumArrayLength','maximumStructureDepth','maximumValueLength','maximumTotalLengthOfJSONData','tolerateJSONParsingWarnings'].includes(k)))unsupported();
        let data;
        try{data=parse(r.body)}catch(e){
          if(/Duplicate|complex|lossless/.test(e.message))unsupported();
        }
        checks.test(data===undefined,'VIOL_JSON_MALFORMED');
        const measures={maximumTotalLengthOfJSONData:bytes(r.body),...measure(data)};
        for(const [key,val] of Object.entries(measures)){
          const max=limits[key];
          if(max===undefined||max==='any')continue;
          if(!/^\d+$/.test(String(max))||Number(max)>2147483647)unsupported();
          checks.test(val>Number(max),'VIOL_JSON_FORMAT',key);
        }
        if(data!==undefined&&(profile.hasValidationFiles||profile.validationFiles?.length)){
          if(profile.handleJsonValuesAsParameters)unsupported();
          if(!cache.has(profile))cache.set(profile,schemas(profileFiles(profile,p)));
          checks.test(!validate(cache.get(profile),data),'VIOL_JSON_SCHEMA');
        }
      }
      const hits=[...checks.hits],info={triggers:[...checks.triggers],tested:[...checks.tested]};
      if(!hits.length)return {result:'No finding',reason:checks.tested.size?'Modeled checks only':'No applicable explicit check',...info};
      const rows=hits.map(name=>index.violations.get(name)||[]);
      info.actions=Object.fromEntries(hits.map((name,i)=>{
        const rule=rows[i].length===1?rows[i][0]:null;
        return [name,Object.fromEntries(['learn','alarm','block'].map(key=>[key,typeof rule?.[key]==='boolean'?rule[key]:null]))];
      }));
      const text=hits.join(', ');
      if(p.enforcementMode==='transparent')return {result:'Monitor',reason:text,...info};
      if(p.enforcementMode!=='blocking'||rows.some(a=>a.length!==1||typeof a[0].block!=='boolean'))return {...unknown(text+' · Confirm action'),...info};
      return {result:rows.some(a=>a[0].block)?'Block flag':'Monitor',reason:text,...info};
    }catch{return unknown('Unsupported rule, schema or ambiguous input')}
  };
}
export function compare(base,candidate,raw,method='',prefix=''){
  const policies=[base,candidate].map(x=>documentOf(x).policy);
  const paired=policies.some(p=>['headers','parameters','filetypes'].some(k=>list(p[k]).length)||
    list(p.urls).some(u=>typeof u?.isAllowed==='boolean'||u?.mandatoryBody===true));
  const [a,b]=policies.map(p=>evaluator(p,paired));
  const all=capture(raw),cases=[];
  for(const r of all){
    if(!r.invalid&&((method&&method!==r.method)||(prefix&&!r.path.startsWith(prefix))))continue;
    const before=a(r),after=b(r);
    if(before.result==='No finding'&&after.result==='No finding'&&!before.tested.length&&!after.tested.length)
      for(const lane of [before,after])lane.result='Review';
    const review=[before,after].some(x=>x.result==='Review');
    const added=(after.triggers||[]).filter(k=>!before.triggers?.includes(k));
    const removed=(before.triggers||[]).filter(k=>!after.triggers?.includes(k));
    const actionChanges=[];
    for(const [code,flags] of Object.entries(before.actions||{})){
      const next=after.actions?.[code];
      if(next)for(const key of ['learn','alarm','block'])if(flags[key]!==next[key])
        actionChanges.push(code+' '+key+' · '+(flags[key]??'inherit')+' → '+(next[key]??'inherit'));
    }
    const changed=before.result!==after.result||!!added.length||!!removed.length||!!actionChanges.length||review&&before.reason!==after.reason;
    const signals=[...added,...removed,...actionChanges];
    if(!signals.length&&changed&&!review)signals.push('Enforcement or block action');
    const row={id:r.id,method:r.method||'—',before,after,review,changed,added,removed,actionChanges,signals};
    row.category=classifyLocal(row);cases.push(row);
  }
  check(cases.length,'No requests match the filters.');
  const unmodeled=[];
  for(const [key,title] of [['signatures','Attack signatures'],['signature-sets','Signature sets'],['signature-settings','Signature staging'],['cookies','Cookie integrity'],['methods','Method defaults'],['template','Template defaults'],['xml-profiles','XML profiles'],['websocket-urls','WebSocket rules'],['graphql-profiles','GraphQL profiles']]){
    if(JSON.stringify(policies[0][key])!==JSON.stringify(policies[1][key]))unmodeled.push(title);
  }
  return {unmodeled,scope:'Local estimates for selected explicit request and JSON checks only. No signature or live device verdict.',total:all.length,cases,
    groups:summarize(cases),changed:cases.filter(c=>c.changed).length,review:cases.filter(c=>c.review).length,
    newBlocks:cases.filter(c=>c.category==='newBlock').length,lostBlocks:cases.filter(c=>c.category==='lostBlock').length};
}
if(typeof WorkerGlobalScope!=='undefined'){
  self.onmessage=({data})=>{
    try{self.postMessage({report:compare(...data)})}
    catch(e){self.postMessage({error:/capture|requests|8 MiB|policy/.test(e.message)?e.message:'Check both policy documents and the capture format.'})}
  };
}
