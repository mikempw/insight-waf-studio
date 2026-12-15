// Local, bounded policy checks. No request URL is ever used as a destination.
import {documentOf,object,list,parse,bytes,schemas,profileFiles} from './document.mjs';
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
      const lines=raw.split('\n',2002).filter(x=>x.trim());
      check(lines.length<=2000,'Too many requests');
      rows=lines.map(parse);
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
      const headers=list(r.headers).filter(h=>String(h?.name).toLowerCase()==='content-type');
      if(headers.length>1||r.postData?.encoding||r.postData?.params)unsupported();
      const contentType=headers[0]?.value??r.contentType??r.postData?.mimeType;
      if(typeof contentType!=='string'||contentType.length>256)unsupported();
      const body=r.postData?.text??(typeof r.body==='string'?r.body:JSON.stringify(r.body));
      if(typeof body!=='string'||bytes(body)>262144)unsupported();
      const protocol=(m[1]||r.protocol||'https').toLowerCase();
      if(!['http','https'].includes(protocol))unsupported();
      return {id:i+1,method,path,protocol,contentType,body};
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
function findProfile(p,r){
  const exact=[],wild=[];
  for(const u of list(p.urls)){
    if(!object(u)||u.$ref||typeof u.name!=='string'||(u.type!==undefined&&!['explicit','wildcard'].includes(u.type)))unsupported();
    if(u.protocol&&u.protocol!==r.protocol)continue;
    if(u.method&&u.method!=='*'&&u.method!==r.method)continue;
    if(p.caseInsensitive===undefined&&u.name!==r.path&&u.name.toLowerCase()===r.path.toLowerCase())unsupported();
    const name=p.caseInsensitive?u.name.toLowerCase():u.name;
    const path=p.caseInsensitive?r.path.toLowerCase():r.path;
    if(u.type==='wildcard'||!u.type&&/[*?]/.test(name)){
      if(match(name,path)){
        if(u.wildcardIncludesSlash!==true&&path.slice(name.search(/[*?]/)).includes('/'))unsupported();
        wild.push(u);
      }
    }else if(name===path)exact.push(u);
  }
  const hits=exact.length?exact:wild;
  if(hits.length!==1)return {reason:hits.length?'Ambiguous URL':'No explicit URL match'};
  const u=hits[0];
  if(u.$action||u.performStaging||u.isAllowed===false||u.methodsOverrideOnUrlCheck)unsupported();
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
    const profiles=list(p['json-profiles']).filter(x=>x?.name&&x.name===rule.contentProfile?.name&&!x.$action);
    return profiles.length===1?{profile:profiles[0]}:{reason:'Missing or inherited profile'};
  }
  return {reason:'No matching JSON rule'};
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
function evaluator(p){
  const cache=new Map();
  return r=>{
    const unknown=reason=>({result:'Review',reason});
    if(r.invalid)return unknown('Missing or unsupported request data');
    try{
      const {profile,reason}=findProfile(p,r);
      if(!profile)return unknown(reason);
      const hits=[];
      const limits=profile.defenseAttributes??{};
      if(!object(limits)||Object.keys(limits).some(k=>!['maximumArrayLength','maximumStructureDepth','maximumValueLength','maximumTotalLengthOfJSONData','tolerateJSONParsingWarnings'].includes(k)))unsupported();
      let data;
      try{data=parse(r.body)}catch(e){
        if(/Duplicate|complex|lossless/.test(e.message))unsupported();
        hits.push('VIOL_JSON_MALFORMED');
      }
      const measures={maximumTotalLengthOfJSONData:bytes(r.body),...measure(data)};
      for(const [key,val] of Object.entries(measures)){
        const max=limits[key];
        if(max===undefined||max==='any')continue;
        if(!/^\d+$/.test(String(max))||Number(max)>2147483647)unsupported();
        if(val>Number(max)){hits.push('VIOL_JSON_FORMAT');break}
      }
      if(data!==undefined&&(profile.hasValidationFiles||profile.validationFiles?.length)){
        if(profile.handleJsonValuesAsParameters)unsupported();
        if(!cache.has(profile))cache.set(profile,schemas(profileFiles(profile,p)));
        if(!validate(cache.get(profile),data))hits.push('VIOL_JSON_SCHEMA');
      }
      if(!hits.length)return {result:'No finding',reason:'Modeled JSON checks only'};
      const rows=hits.map(name=>list(p['blocking-settings']?.violations).filter(x=>x?.name===name));
      const reasonText=hits.join(', ');
      if(p.enforcementMode==='transparent')return {result:'Monitor',reason:reasonText};
      if(p.enforcementMode!=='blocking'||rows.some(a=>a.length!==1||typeof a[0].block!=='boolean'))return unknown(reasonText+' · Confirm action');
      return {result:rows.some(a=>a[0].block)?'Block flag':'Monitor',reason:reasonText};
    }catch{return unknown('Unsupported rule, schema or ambiguous input')}
  };
}
export function compare(base,candidate,raw,method='',prefix=''){
  const a=evaluator(documentOf(base).policy),b=evaluator(documentOf(candidate).policy);
  const all=capture(raw);
  const cases=[];
  for(const r of all){
    if(!r.invalid&&((method&&method!==r.method)||(prefix&&!r.path.startsWith(prefix))))continue;
    const before=a(r),after=b(r);
    const review=[before,after].some(x=>x.result==='Review');
    const changed=before.result!==after.result||before.reason!==after.reason;
    cases.push({id:r.id,method:r.method||'—',before,after,review,changed});
  }
  check(cases.length,'No requests match the filters.');
  return {scope:'Local JSON estimates only. No signature or live device verdict.',total:all.length,cases,
    changed:cases.filter(c=>c.changed).length,review:cases.filter(c=>c.review).length,
    newBlocks:cases.filter(c=>!c.review&&c.before.result!=='Block flag'&&c.after.result==='Block flag').length,
    lostBlocks:cases.filter(c=>!c.review&&c.before.result==='Block flag'&&c.after.result!=='Block flag').length};
}
if(typeof WorkerGlobalScope!=='undefined'){
  self.onmessage=({data})=>{
    try{self.postMessage({report:compare(...data)})}
    catch(e){self.postMessage({error:/capture|requests|8 MiB|policy/.test(e.message)?e.message:'Check both policy documents and the capture format.'})}
  };
}
