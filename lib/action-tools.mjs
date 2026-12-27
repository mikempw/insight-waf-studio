// The same contracts drive the authenticated HTTP adapter and stdio discovery.
// Only the host can bind a Studio session and transport credentials.
import {localCall,tool} from './studio-mcp.mjs';
import {planTools} from './plan-tools.mjs';
const s={type:'string'},raw={...s,maxLength:4194304},change={...s,minLength:1,maxLength:32768};
const device={id:s},policy={...device,policy:s},approval={ticket:s,confirm:s};
const target={id:s,host:s,name:s,tlsName:s,ca:{...s,maxLength:49152}};
const trust={type:'object',properties:{ticket:s,fingerprint:s},required:['ticket','fingerprint'],additionalProperties:false};
const ids={type:'array',items:s},original={original:s},session={...original,session:s};
const capture={...original,raw,route:s,capture_seconds:{type:'integer'},sample_percent:{type:'number'},max_records:{type:'integer'}};
export const actions=new Map();
function add(op,description,properties={},required=Object.keys(properties),readOnly=false){
 const name=(op.startsWith('bigip/')?'':'studio_')+op.replace(/[-/]/g,'_');
 actions.set(op,tool(name,description,properties,required,readOnly));
}
function read(op,description,properties,required){add(op,description,properties,required,true)}
read('setup/status','Inspect Studio setup and sandbox controller availability.');
read('bigip/devices','List device connections visible to this session.');
read('bigip/probe','Inspect a management TLS certificate before authentication.',target,[]);
add('bigip/connect','Connect using the operator’s private credentials and verified TLS settings.',{...target,trust},[]);
add('bigip/disconnect','Discard this session’s BIG-IP connection.',device);
add('bigip/forget','Remove the saved connection and discard active sessions for this device.',device);
read('bigip/list','List WAF policies on a connected BIG-IP.',device);
read('bigip/compatibility','Inspect TMOS and WAF compatibility on a connected BIG-IP.',device);
add('bigip/export','Fetch a WAF policy into this session.',{...policy,format:{enum:['json','xml']}});
read('bigip/coverage','Compare selected deployment findings with a current policy export.',
 {...policy,...original,application:s,deployment:s,reviewDigest:s});
read('bigip/history','List local policy revisions for this device.',policy);
add('bigip/checkpoint','Save a protected policy revision.',policy);
read('bigip/create-preview','Check the target for a proposed inactive policy. Preview only.',{...device,raw});
read('bigip/update-preview','Compare an inactive policy with a draft or saved revision. Preview only.',
 {...policy,...original,raw,version:s},['id','policy']);
for(const prefix of ['','work-']){
 const fields=prefix?{raw,ids}:{id:s,ids};
 add(prefix+'plan','Check policy compatibility on the selected staging targets.',fields);
 add(prefix+'stage','Simulate policy staging in demo mode only.',{...fields,...approval});
}
read('sandbox/status','Read the Replay controller status and recovery state.');
add('sandbox/review','Review a sandbox policy replay.',{mode:s});
add('sandbox/test','Submit the confirmed, reviewed replay.',approval);
read('sandbox/guided-status','Inspect session ownership and capture readiness.',original,[]);
add('sandbox/guided-review','Review a bounded capture for the current policy.',capture);
add('sandbox/guided-start','Start the reviewed capture with operator confirmation.',{...capture,...approval});
add('sandbox/guided-run','Replay the approved policy candidate.',{...session,raw,confirm:s});
for(const op of ['stop','purge','cancel'])add('sandbox/guided-'+op,op+' the owned replay session.',session,['session']);
add('sandbox/guided-emergency','Stop capture and request emergency cleanup.',session,[]);
add('sandbox/guided-recover','Recover an interrupted source after confirmation.',{...original,confirm:s},['confirm']);
read('sandbox/ve-status','Inspect the VE setup job.');
add('sandbox/ve-preview','Check the dedicated sandbox VE setup and recovery plan.');
add('sandbox/ve-apply','Submit the confirmed sandbox setup or recovery ticket.',approval);
actions.set('verify/inspect',tool('bigip_lab_inspect','Inspect the pinned lab VE and return a scoped LTM listing.',{},[],true));
actions.set('verify/compare',tool('bigip_lab_validate_transaction','Validate the proposed batch and generated inverse on the inspected VE without committing.',{id:s,confirm:s,change}));
add('deployment/enroll','Enroll one standalone target with a pinned public key and service expectations.',
 {management:s,service:s,user:s,hostKey:s,before:s,after:s});
for(const [action,entry] of Object.entries(planTools))actions.set('deployment/'+action,entry);

export function deviceAction(op){
 return /^(?:deployment|verify|setup|sandbox|bigip)\//.test(op)||/^(?:work-)?(?:plan|stage)$/.test(op);
}
export async function runAction(op,body,invoke){
 if(!deviceAction(op))return invoke(body);
 const entry=actions.get(op);
 if(!entry)throw Error('Unsupported BIG-IP operation.');
 let args=body,secrets={};
 if(op==='bigip/connect'){
  const {user,password,token,...fields}=body;
  args=fields;
  secrets={user,password,token};
 }
 if(!entry.valid(args))throw Error('Invalid fields for '+entry.definition.name+'.');
 return localCall(entry,args,input=>invoke({...input,...secrets}));
}
