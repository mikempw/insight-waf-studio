// A draft factory only. These accepted originals need review because the
// intended behavior can change. Never apply a suggestion automatically.
import {warningExamples} from './verified-alternatives.mjs';

const tasks=['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment'];
const templates=new Map();
const defaults=Object.freeze({prefix:'qa',first:'192.0.2.81',second:'192.0.2.82',vip:'198.51.100.91'});

function correction(task,text){
 const field=(pattern,after,reason)=>{
  const before=text.match(pattern)?.[0];
  if(!before||before===after||text.split(before).length!==2)throw Error('Service template changed.');
  return {before,after,reason};
 };
 if(task===tasks[0])return field(/interval \d+ timeout \d+/,'interval 5 timeout 16',
  'Replace zero monitor timing with a five-second interval and a 16-second timeout. Verify failure detection and recovery for both backends.');
 if(task===tasks[1])return field(/min-active-members \d+/,'min-active-members 2',
  'The pool has two members. Set the threshold to two and confirm which members receive connections when a backend fails.');
 if(task===tasks[2]){
  const source=text.includes('rate-limit-src-mask');
  return field(/rate-limit-(?:src|dst)-mask \d+/,source?'rate-limit-src-mask 32':'rate-limit-dst-mask 32',
   'Use a full 32-bit IPv4 mask. '+(source?
    'Compare throttling and counters from two source addresses.':
    'Test separate destination counters on a multi-address listener. This example uses a single destination.'));
 }
 if(text.includes('{ asm disable }'))return field(/\{ asm disable \}/,'{ asm enable policy /Common/qa_waf }',
  'Enable inspection with the declared active policy. Confirm enforcement and test legitimate requests before adopting this change.');
 return field(/\{ inactive /,'{ active ',
  'Activate the attached ASM policy. '+(text.includes('blocking-mode disabled')?
   'Blocking remains disabled. Verify inspection events without claiming prevention.':
   'Confirm the intended blocking mode and test allowed and denied requests.'));
}

export const serviceFixes=Object.freeze(tasks.flatMap(task=>warningExamples(task).map(({index,label,text})=>{
 const fix=Object.freeze({index,label,task,modules:index>=53?'asm,gtm,ltm':'asm,ltm',...correction(task,text)});
 templates.set(index,{text,fix});
 return fix;
})));

function validate({prefix,first,second,vip}){
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Use a prefix of up to 40 letters, numbers, underscores and hyphens beginning with a letter.');
 const addresses=[first,second,vip];
 if(addresses.some(ip=>typeof ip!=='string'||ip.length>15||ip.split('.').length!==4||
    ip.split('.').some(n=>!/^(?:0|[1-9]\d{0,2})$/.test(n)||Number(n)>255)))
  throw Error('Enter valid IPv4 addresses.');
 if(new Set(addresses).size!==3)throw Error('Choose distinct node and virtual server addresses.');
}

export function generateServiceFix(index,options={}){
 const template=templates.get(index);
 if(!template)throw Error('Choose a service review.');
 if(!options||typeof options!=='object'||Array.isArray(options)||
    Reflect.ownKeys(options).some(key=>!Object.hasOwn(defaults,key)))throw Error('Unknown service option.');
 const values={...defaults,...options};
 validate(values);
 const {text,fix}=template;
 // Substitute once. Swapping nodes or reusing the example VIP for a node
 // cannot cause a second replacement in an already substituted address.
 const translate=s=>s.replace(/qa_|192\.0\.2\.81|192\.0\.2\.82|198\.51\.100\.91/g,token=>
  token==='qa_'?values.prefix+'_':token===defaults.first?values.first:token===defaults.second?values.second:values.vip);
 const original=translate(text),before=translate(fix.before),after=translate(fix.after);
 const corrected=translate(text.replace(fix.before,()=>fix.after));
 return Object.freeze({...fix,before,after,original,corrected,customized:original!==text,
  requiresVerification:true,deploymentEnabled:false});
}

// Recognize only complete generated declarations, including all repeated
// references. Do not edit pasted fragments, mixed proposals or existing state.
export function suggestServiceFix(text){
 if(typeof text!=='string'||text.length>8192)return null;
 const a=text.match(/^ltm node \/Common\/([A-Za-z][A-Za-z0-9_-]{0,39})_a \{ address ([0-9.]{7,15}) \}$/m);
 const b=text.match(/^ltm node \/Common\/[A-Za-z][A-Za-z0-9_-]{0,39}_b \{ address ([0-9.]{7,15}) \}$/m);
 const listener=text.match(/ destination \/Common\/([0-9.]{7,15}):/);
 if(!a||!b||!listener)return null;
 const options={prefix:a[1],first:a[2],second:b[1],vip:listener[1]};
 try{validate(options)}catch{return null}
 for(const {index} of serviceFixes){
  const fix=generateServiceFix(index,options);
  if(fix.original===text)return fix;
 }
 return null;
}

// Project only the fixed, unedited LTM examples. The monitor variant uses
// the existing BIG-IP HTTPS monitor so rollback never deletes that object.
export function ltmAlternative(index){
 if(arguments.length!==1||!Number.isInteger(index)||index<0||index>=34||!templates.has(index))return null;
 const fix=generateServiceFix(index);
 const builtin=fix.task==='ltm/Pool monitor';
 const lines=fix.corrected.trimEnd().split('\n');
 if(builtin){
  if(!lines[0].startsWith('ltm monitor https /Common/qa_health '))return null;
  lines.shift();
 }
 if(lines.length!==4)return null;
 const commands=lines.map(line=>{
  const [,head,fields]=/^(ltm (?:node|virtual|pool) \/Common\/qa_[a-z]+) \{ (.*) \}$/.exec(line);
  const body=fields.replace(/(^| )(members|profiles) \{/g,'$1$2 add {')
   .replace(' persist {',' persist replace-all-with {')
   .replace(/(qa_[ab]:8443) \{ address 192\.0\.2\.8[12] \}/g,'$1')
   .replace(/(priority-group (?:5|10)) address 192\.0\.2\.8[12]/g,'$1')
   .replace(/(\/Common\/(?:http|tcp)) \{ \}/g,'$1 { context all }')
   .replace('monitor /Common/qa_health','monitor /Common/https');
  return 'create '+head+' '+body;
 });
 return Object.freeze({builtin,change:commands.join('\n'),base:'sys global-settings { hostname lab.example.invalid }\n',
  target:'17.5.1.6',deploymentEnabled:false});
}
