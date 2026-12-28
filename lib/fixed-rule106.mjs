// Offline candidate only. There is no transport, adapter or release gate.
// The merge text contains only desired declarations. It cannot remove a
// rule by omission and must never be used as a rollback or a commit script.
import {createHash} from 'node:crypto';
import {isIPv4} from 'node:net';
import {operations} from '../public/ltm-operations.mjs';

const rule=operations.find(o=>o.task==='iRule');
const attach=operations.find(o=>o.task==='Rule attachment');
const body='when HTTP_REQUEST { return }';
const hash=s=>createHash('sha256').update(s).digest('hex');
const check=(ok,code='FIXED_RULE_INVENTORY')=>{if(!ok)throw Error(code)};
const declaration=name=>'ltm rule '+name+' {\n    '+body+'\n}\n';
const binding=name=>' rules { '+name+' }';
const path=name=>{
 check(typeof name==='string'&&/^\/Common\/[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(name)&&
  !/\/(?:all|none|default|recursive|glob|regex)$/i.test(name),'FIXED_RULE_PATH');
 return name;
};

// Pinned control payloads for a future verify-merge comparison. The
// historical listener is a new object. It is not an edit of qa_vip.
const control=declaration('/Common/qa_rule');
export const fixedRuleControls=Object.freeze({
 detached:control,
 listener:control+'ltm virtual /Common/qa_web { destination /Common/198.51.100.31:443 profiles { /Common/tcp { } /Common/http { } } rules { /Common/qa_rule } }\n'
});

function proposal(commands){
 check(typeof commands==='string'&&commands.length<=1024,'FIXED_RULE_PROPOSAL');
 const lines=commands.split('\n');
 const create=rule.parse(lines[0]);
 const target=attach.parse(lines[create?1:0]);
 check(lines.length===Number(!!create)+Number(!!target),'FIXED_RULE_PROPOSAL');
 if(create&&target)check(create.object===target.value,'FIXED_RULE_REFERENCE');
 const name=path(create?.object??target.value);
 const virtual=target?path(target.object):null;
 return {create,target,name,ruleKey:'ltm rule '+name,virtualKey:virtual?'ltm virtual '+virtual:null};
}

// Only a bare listener is modeled. Unsupported pool, TLS, VLAN, rule,
// persistence and policy settings cannot silently disappear from the merge.
function listener(fields,plan){
 const m=/^destination \/Common\/([0-9.]+):([1-9]\d{0,4}|http|https) ip-protocol tcp profiles \{ \/Common\/(http|tcp) \{ \} \/Common\/(http|tcp) \{ \} \}(?: rules \{ (\/Common\/[A-Za-z0-9_-]+) \})?$/.exec(fields);
 check(m&&isIPv4(m[1])&&!(Number(m[2])>65535)&&m[3]!==m[4],'FIXED_RULE_LISTENER');
 if(m[5])check(m[5]===plan.name,'FIXED_RULE_REFERENCE');
}

// Sanitized projection: module levels, target rule and, for an attachment,
// both stock profile name markers and the existing virtual's complete body.
// Closed grammar excludes unknown stanzas and arbitrary Tcl even in reads.
function inventory(raw,plan){
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536);
 const text=raw.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_.:/{} \t\n-]/.test(text));
 const db=new Map();
 for(let i=0;i<text.length;){
  if(text[i]==='\n'){i++;continue}
  const open=text.indexOf('{',i);
  check(open>i&&open-i<128);
  const heading=text.slice(i,open);
  check(/^(?:sys provision [a-z][a-z0-9-]*|ltm (?:rule|virtual|profile tcp|profile http) \/?Common\/[A-Za-z0-9_-]+) $/.test(heading));
  const key=heading.trimEnd().replace(' Common/',' /Common/');
  check(!db.has(key),'FIXED_RULE_DUPLICATE');
  let depth=1;
  for(i=open+1;i<text.length&&depth;i++){
   if(text[i]==='{')depth++;
   if(text[i]==='}')depth--;
   check(depth<=3);
  }
  check(!depth&&(i===text.length||text[i]==='\n'));
  const content=text.slice(open+1,i-1).trim();
  let fields=content.replace(/\s+/g,' ').replaceAll(' Common/',' /Common/');
  if(key.startsWith('sys provision ')){
   check(fields==='level nominal'||fields==='level none','FIXED_RULE_PROVISIONING');
  }else if(key===plan.ruleKey){
   check(content===body,'FIXED_RULE_BODY');
  }else if(key===plan.virtualKey){
   listener(fields,plan);
  }else{
   check(plan.target&&['ltm profile tcp /Common/tcp','ltm profile http /Common/http'].includes(key)&&!fields);
  }
  db.set(key,fields);
 }
 const active=[...db.values()].filter(v=>v==='level nominal').length;
 check(active===2&&db.get('sys provision ltm')==='level nominal'&&
  ['asm','apm'].some(id=>db.get('sys provision '+id)==='level nominal'),'FIXED_RULE_PROVISIONING');
 if(plan.target)check(db.has(plan.virtualKey)&&db.has('ltm profile tcp /Common/tcp')&&
  db.has('ltm profile http /Common/http'),'FIXED_RULE_DEPENDENCY');
 return db;
}
function stanza(key,fields){
 return key.startsWith('ltm rule ')?declaration(key.slice(9)):key+' { '+(fields?fields+' ':'')+'}\n';
}
const listing=db=>[...db.keys()].sort().map(key=>stanza(key,db.get(key))).join('');

// Interpret the exact inverse against the observed state in dependency
// order. A pre-existing rule is never eligible for deletion.
function recover(plan,post,undo){
 const {target,create,ruleKey,virtualKey,name}=plan;
 const lines=undo.split('\n'),restored=new Map(post);
 check(restored.get(ruleKey)===body,'FIXED_RULE_READBACK');
 if(target){
  const fields=restored.get(virtualKey),suffix=binding(name);
  check(lines.shift()==='modify '+virtualKey+' rules none'&&fields.endsWith(suffix),'FIXED_RULE_DETACH');
  restored.set(virtualKey,fields.slice(0,-suffix.length));
 }
 if(create)check(lines.shift()==='delete '+ruleKey&&restored.delete(ruleKey),'FIXED_RULE_DELETE');
 check(!lines.length,'FIXED_RULE_INVERSE');
 return listing(restored);
}

export function fixedRulePlan(commands,before){
 const plan=proposal(commands);
 const {create,target,ruleKey,virtualKey,name}=plan;
 const db=inventory(before,plan),base=listing(db);
 const inverse=[],merge=[];
 if(create){
  inverse.push(rule.inverse(create,base));
  db.set(ruleKey,body);
  merge.push(declaration(name));
  check(rule.readback(create,listing(db)),'FIXED_RULE_READBACK');
 }
 if(target){
  check(db.has(ruleKey),'FIXED_RULE_REFERENCE');
  const previous=listing(db);
  inverse.unshift(attach.inverse(target,previous));
  db.set(virtualKey,db.get(virtualKey)+binding(name));
  merge.push(stanza(virtualKey,db.get(virtualKey)));
  check(attach.readback(target,listing(db),previous),'FIXED_RULE_READBACK');
 }
 const desired=listing(db),undo=inverse.join('\n'),payload=merge.join('');
 check(recover(plan,inventory(desired,plan),undo)===base,'FIXED_RULE_ROLLBACK');
 return Object.freeze({desired,undo,merge:payload,mergeHash:hash(payload),baselineHash:hash(before),
  decision:'REVIEW',productionApproved:false,deploymentEnabled:false,rollbackVerified:false,applianceVerified:false});
}

export function fixedRuleReadback(commands,before,post,undo){
 const expected=fixedRulePlan(commands,before),plan=proposal(commands);
 check(undo===expected.undo,'FIXED_RULE_INVERSE');
 const observed=inventory(post,plan);
 check(listing(observed)===expected.desired,'FIXED_RULE_READBACK');
 check(recover(plan,observed,undo)===listing(inventory(before,plan)),'FIXED_RULE_ROLLBACK');
 return true;
}
export function fixedRuleRestored(commands,before,restored,undo){
 const expected=fixedRulePlan(commands,before),plan=proposal(commands);
 check(undo===expected.undo,'FIXED_RULE_INVERSE');
 check(listing(inventory(restored,plan))===listing(inventory(before,plan)),'FIXED_RULE_RESTORATION');
 return true;
}
