// Compare two independently inspected client IPs. This is not a session table.
import {modeledBaseline} from './merge-generator.mjs';
import {sourcemaskExamples} from './rc91-sourcemask-examples.mjs';

const examples=sourcemaskExamples(),profiles=['asm,ltm','apm,ltm'];
const byId=new Map(examples.map(row=>[row.id,row]));
const byText=new Map(examples.map(row=>[row.text,row]));

export function maskOptions(group){
 return examples.filter(row=>row.group===group);
}
export function sourceMaskDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose a source mask and a modeled profile.');
 const web=row.group==='http';
 const request=Object.freeze({source:'203.0.113.11',destination:'198.51.100.99',port:80,
  protocol:'tcp',hostname:web?'shop.example.invalid':'',uri:web?'/shop':''});
 return Object.freeze({...row,request,second:'203.0.113.91',profile,base:modeledBaseline(profile),deploymentEnabled:false});
}
export function sourceMaskForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?sourceMaskDraft(row.id,profile):null;
}

// The comparison layer additionally checks recorded rejection and acceptance
// for these exact declarations and both inventories before offering a change.
export function sourceMaskPair(text){
 const row=byText.get(text);
 if(!row)return null;
 const key=row.id.slice(row.group.length+1);
 const alternative=byId.get(row.group+'-subnet');
 const mask=['split','inverse','width','cidr','invalid','word'].includes(key);
 const time=['timeout--1','timeout-immediate','timeout-disabled','timeout-default','timeout-bad'].includes(key);
 const advice={
  'timeout-4294967296':'The supplied value exceeds 32 bits. Compare a 180-second timeout and confirm the intended persistence lifetime.',
  'timeout-0':'Zero was rejected. This example uses 180 seconds. Confirm the intended expiry before choosing a timeout.',
  missing:'Set defaults-from to the built-in source_addr parent. Check which inherited settings are required.',
  wrong:'Use a source address parent for a source address profile. Cookie and source profiles have different behavior.',
  detached:'Point the listener at the declared stick91_client profile. Confirm it should be the default.',
  fallback:'A fallback alone has no primary attachment. This comparison promotes the source profile to the default. Check the intended primary before adapting it.',
  both:'Keep the source default and remove the duplicate fallback. Confirm whether a different fallback is needed.',
  repeat:'Keep a single mask. This comparison retains /24 and drops the /32 setting, so clients in one subnet can share a key.',
  twice:'Keep one timeout. This comparison uses 180 seconds and removes the 60-second setting.'
 }[key]??(time?
  'Compare a numeric timeout of 180 seconds. Review the intended persistence lifetime before using this setting.':
  mask?'Compare a contiguous dotted IPv4 mask of 255.255.255.0. This groups clients in the same /24. A mask of 255.255.255.255 keeps addresses separate.':null);
 return advice?[advice,alternative.text]:null;
}

// Only contiguous IPv4 masks yield a bounded comparison. Check both worker
// projections, including the address each observed request would group under.
function ipv4(value){
 if(typeof value!=='string')return null;
 const parts=value.split('.');
 if(parts.length!==4||parts.some(s=>!/^(0|[1-9]\d{0,2})$/.test(s)||Number(s)>255))return null;
 return parts.map(Number);
}
function path(name){
 return typeof name==='string'&&name.startsWith('/')&&name.slice(1).includes('/')&&name.length<512&&
  name.slice(1).split('/').every(s=>s!=='.'&&s!=='..'&&/^[A-Za-z0-9_.:%-]+$/.test(s));
}
export function checkedGroup(trace,source){
 const data=trace?.source_group;
 if(data===undefined)return null;
 if(!data||data.native_verified!==false||data.traffic_verified!==false||data.persistence_verified!==false||
    typeof data.reason!=='string'||!data.reason)throw Error();
 const {role,profile,network,prefix,mask,timeout}=data;
 if(data.status==='UNRESOLVED'){
  if([role,profile,network,prefix,mask,timeout].some(v=>v!==null))throw Error();
  return data;
 }
 const address=ipv4(source),octets=ipv4(mask);
 if(data.status!=='GROUPED'||!path(trace.virtual)||!address||!octets||
    !Number.isInteger(prefix)||prefix<1||prefix>32||
    !Number.isSafeInteger(timeout)||timeout<1||timeout>4294967295||
    !path(profile)||!['PRIMARY','FALLBACK'].includes(role)||
    !Array.isArray(trace.persistence)||trace.persistence.length!==1||trace.persistence[0]!==trace.default_persistence||
    (role==='PRIMARY'?(trace.default_persistence!==profile||trace.fallback_persistence!==null):
     (trace.fallback_persistence!==profile||trace.default_persistence===profile||!path(trace.default_persistence)))||
    octets.some((value,i)=>value!==256-2**(8-Math.min(8,Math.max(0,prefix-8*i))))||
    address.map((part,i)=>part&octets[i]).join('.')!==network)throw Error();
 return data;
}
export function groupResult(trace,source,other,second){
 const left=checkedGroup(trace,source);
 const right=checkedGroup(other,second);
 if(!left&&!right)return null;
 let match=null;
 if(left?.status==='GROUPED'&&right?.status==='GROUPED'&&trace.virtual===other.virtual&&
    ['role','profile','mask','prefix','timeout'].every(field=>left[field]===right[field]))match=left.network===right.network;
 return {left,right,match};
}
const el=(tag,text)=>Object.assign(document.createElement(tag),{textContent:text});
export function sourceGroupPanel(trace,source,other,second){
 const result=groupResult(trace,source,other,second);
 if(!result)return null;
 const box=el('div','');
 box.className='flowSourceGroup';
 const {left,right,match}=result;
 box.append(el('strong',!second?'Source address key':match===null?'Source comparison unresolved':
  match?'Same configured source key':'Different configured source keys'));
 for(const [address,row] of [[source,left],[second,right]]){
  if(!address)continue;
  if(row?.status!=='GROUPED'){
   box.append(el('p',address+' · '+(row?.reason||'No comparable source profile.')));
   continue;
  }
  if(row===left||match===null)box.append(el('p',(row.role==='FALLBACK'?'Fallback only':'Primary')+' · '+row.profile+
   ' · Mask '+row.mask+' /'+row.prefix+' · Timeout '+row.timeout+(row.timeout===1?' second':' seconds')));
  box.append(el('p',address+' → '+row.network));
 }
 if(second&&match===null)box.append(el('p','Compare two IPv4 clients on the same listener and persistence profile.'));
 if(left?.role==='FALLBACK'||right?.role==='FALLBACK')box.append(el('p','The model cannot establish whether the fallback is used.'));
 box.append(el('p','Only the configured address grouping is modeled. No persistence records, backend selection or delivery were verified.'));
 return box;
}
