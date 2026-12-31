// An authenticated administrator can enroll one target. Deployment requests
// never carry SSH credentials, device addresses or a client-provided inverse.
import {attachment107,ldap107,wafGraph107,wafSignature107,ve107Command,ve107Proposal} from './ve-scope107.mjs';
import {file107Dispatch} from './file-scope107.mjs';

const fileToken=value=>typeof value==='string'&&value.trimStart().startsWith('studio-file107-');

// Two fixed proposals can share an inverse. Bind the response to the
// approved proposal itself. A later status read has its own journal entry.
function matchesDeployment(result,review){
 if(!result||!review||result.management!==review.management||result.service!==review.service)return false;
 // Automatic recovery normally omits the proposal and rollback receipt.
 const recovered=result.status==='RECOVERED_FAILURE';
 return (result.status==='RETAINED'||recovered)&&['change','undo','receipt'].every(key=>
  (recovered&&!Object.hasOwn(result,key))||result[key]===review[key]);
}

const reasons={
 TEMPORAL_UNAVAILABLE:'Check the Temporal worker in Deployment status. No new write can start while it is unavailable.',
 DELIVERY_UNCONFIRMED:'The workflow did not return a confirmed result. Inspect the controller journal and BIG-IP before taking further action.',
 EXTENDED_SERVICE_POLICY:'This change should preserve the service response. Enroll a service with the same expected response before and after deployment.',
 EXTENDED_UNQUALIFIED:'This operator lacks paired deployment and rollback evidence for the selected task.',
 EXTENDED_SINGLE_OPERATION:'Review and deploy this task separately.',
 SETTINGS_PREIMAGE:'Review the original setting. Resolver replacement requires none or one IPv4 address. The URL update schedule must already be enabled.',
 SETTINGS_INVENTORY:'The current settings could not be read unambiguously. Review the scoped listing and provisioning.',
 EMPTY_EXISTS:'Choose an unused partition or group name.',
 EMPTY_NAMESPACE:'Check that the device is standalone and the proposed namespace is empty.',
 EMPTY_PROVISIONING:'This operation requires nominal LTM with either ASM or APM alone.',
 EXTENDED_PREIMAGE:'Check the current settings. This operation requires an empty destination list or a new object.',
 EXTENDED_EXISTS:'Choose a new name. This operation cannot overwrite an existing object.',
 ENGINE:'Use the tested operator package, paired evidence and executable Rust engine.',
 ENROLLMENT:'Check the public host key, service response hashes and local permissions. Studio cannot replace an existing enrollment.',
 UNCONFIRMED:'Check target.json, known_hosts, plan-service.json and the private journal on the operator.',
 CONNECT:'Check the enrolled host key, controller SSH agent and BIG-IP readiness.',
 READINESS:'Check TMOS version, standalone role, provisioning and the device lock.',
 UNSUPPORTED_TASK:'This command has no typed live adapter. Use the supported wizard tasks.',
 UNSUPPORTED_SYNTAX:'Use a bounded wizard transaction without CLI control lines.',
 REPEATED_OBJECT:'Combine edits to the same object into one supported task.',
 RUST_REJECTED:'The running configuration failed strict verification. Check object references, explicit starting values and rollback.',
 RISK_BLOCK:'The target check found a blocking risk. Resolve it in the plan.',
 ENGINE_DISAGREEMENT:'The Rust and browser engines disagree. Check the installed build.',
 ROLLBACK_BLOCK:'The full inverse could not be verified. Check the rollback details.',
 UNSUPPORTED_INVERSE:'The generated rollback is outside the live adapter.',
 MCPD_FORWARD_UNCONFIRMED:'The BIG-IP did not validate the proposed batch. Check object names and dependencies before retrying.',
 MCPD_INVERSE_UNCONFIRMED:'The forward check passed, but the BIG-IP could not validate the batch together with its inverse. Review the rollback and split unrelated objects into separate changes.',
 MCPD_UNCONFIRMED:'The controller did not receive a complete validation response. Check device health and the last recorded state before retrying.',
 MCPD_REJECTED:'MCPD did not confirm the transaction and its reversal. Check dependencies on the device.',
 COMMIT_UNCONFIRMED:'The BIG-IP may have committed the change. Studio lost confirmation before it could verify the new state or recovery.',
 POST_STATE:'The BIG-IP may have committed the change. Studio could not confirm a distinct, complete configuration after submission.',
 POST_INVERSE:'The BIG-IP applied the change, but Studio could not validate the rollback commands against the new configuration. Compare the affected objects with the reviewed rollback and check service health.',
 POST_DRIFT:'The BIG-IP applied the change, but Studio could not confirm that the configuration stayed stable. Check device readiness and service health, then compare the running configuration with the deployment journal.',
 SERVICE:'The enrolled service failed its health check.',
 DRIFT:'The device changed. Verify the new state before approving again.',
 PENDING:'Check the last deployment and restore it before making another change.',
 EXPIRED:'The five-minute review expired. Check the target again.',
 BUSY:'Another operator request is running. Check deployment status shortly.'
};
export function planActions(parent,api,change,current=()=>true,target=null,selection=null){
 const panel=document.createElement('section');
 panel.className='planVerify livePlan';
 panel.setAttribute('aria-label','Live deployment');
 panel.setAttribute('aria-live','polite');
 parent.append(panel);
 const add=(tag,text)=>{
  const e=document.createElement(tag);
  e.textContent=text;panel.append(e);return e;
 };
 function action(label,op,args,review=null){
  const button=add('button',label);button.type='button';
  if(op==='deploy'||op==='rollback')button.className='primary';
  button.onclick=async()=>{
   if(!panel.isConnected||!current())return;
   panel.replaceChildren();
   const msg=add('p',({review:'Checking current objects, rollback, MCPD and service health…',deploy:'Applying the reviewed transaction and checking service health…',
    rollback:'Restoring the original configuration and checking service health…',status:'Reading the deployment journal…'})[op]);
   msg.setAttribute('role','status');
   try{
    const result=await api('deployment/'+op,args);
    if(!panel.isConnected||!current())return;
    panel.replaceChildren();
    if(op==='deploy'&&!matchesDeployment(result,review)){
     add('h3','Deployment outcome unknown');
     add('p','The deployment response does not match the approved plan. Do not retry the change. Check the deployment journal before taking further action.');
     action('Check deployment status','status',{});
     return;
    }
    show(result);
   }catch(e){
    panel.replaceChildren();
    const code=/\(([A-Z_]+)\)/.exec(e.message)?.[1];
    const reason=reasons[code]||(code?.startsWith('RUST_')?reasons.RUST_REJECTED:null);
    const postCommit=code==='POST_INVERSE'||code==='POST_DRIFT';
    const uncertain=code==='COMMIT_UNCONFIRMED'||code==='POST_STATE';
    add('h3',uncertain?'Deployment outcome unknown':postCommit?'Rollback unconfirmed after deployment':'Deployment needs attention');
    add('p',e.message+' '+(reason||'Check controller enrollment, connectivity and the last recorded state.'));
    if(postCommit||uncertain)add('p','Do not retry deployment or rollback. Check deployment status and preserve the journal until you confirm the current state.');
    else if(op==='deploy'||op==='rollback')add('p','Do not retry an uncertain write. Check the journal first.');
    action('Check deployment status','status',{});
   }
  };
 }
 function setup(){
  add('h3','Set up live deployment');
  add('p','Enroll one standalone BIG-IP on this computer. Confirm its public host key from a trusted source. Studio uses the local SSH agent. Never enter a password or a private key here.');
  const form=add('form','');
  const fields={};
  function field(name,title,example){
   const label=document.createElement('label'),input=document.createElement('input');
   label.textContent=title;input.placeholder=example;input.required=true;
   input.autocomplete='off';input.spellcheck=false;input.type='text';
   input.maxLength=name==='hostKey'?4096:128;
   fields[name]=input;label.append(input);form.append(label);
  }
  field('management','Management IPv4 address','192.0.2.10');
  field('user','SSH account','Account with Bash and TMSH access');
  field('hostKey','OpenSSH public host key','ssh-ed25519 AAAA…');
  field('service','Service IPv4 address','192.0.2.20');
  const hint=document.createElement('p');
  hint.textContent='Studio checks HTTP GET / on port 80. Provide the expected response body SHA-256 for each state. Use the same hash if the response should stay the same.';
  form.append(hint);
  field('before','Expected SHA-256 before deployment','64 hexadecimal characters');
  field('after','Expected SHA-256 after deployment','64 hexadecimal characters');
  const submit=document.createElement('button');submit.textContent='Enroll this BIG-IP';
  submit.type='submit';form.append(submit);
  const error=add('p','');error.setAttribute('role','alert');
  form.onsubmit=async event=>{
   event.preventDefault();
   if(!panel.isConnected||!current()||submit.disabled)return;
   const args=Object.fromEntries(Object.entries(fields).map(([name,input])=>[name,input.value.trim()]));
   if(!/^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+=*$/.test(args.hostKey)){
    error.textContent='Paste the public host key type and base64 key only.';return;
   }
   if(![args.before,args.after].every(x=>/^[a-f0-9]{64}$/i.test(x))){
    error.textContent='Use two SHA-256 values, each with 64 hexadecimal characters.';return;
   }
   args.before=args.before.toLowerCase();args.after=args.after.toLowerCase();
   submit.disabled=true;
   try{
    const result=await api('deployment/enroll',args);
    if(!panel.isConnected||!current())return;
    if(result.status!=='ENROLLED'||result.management!==args.management)throw Error();
    panel.replaceChildren();
    add('h3','Enrolled '+result.management);
    add('p','Studio saved the public settings. The device has not been contacted.');
    if(change)action('Check on enrolled BIG-IP','review',{change});
    else action('Check deployment status','status',{});
   }catch{submit.disabled=false;error.textContent=reasons.ENROLLMENT}
  };
 }
 function show(r){
  const {receipt,status,delivery}=r;
  const file=file107Dispatch(r.change);
  const ldap=r.change===ldap107.change;
  const sig=r.change===wafSignature107.change;
  const graph=r.change===wafGraph107.change;
  const link=file?.family==='link';
  const request=file?.family==='request';
  if(delivery){
   const {mode,state,last}=delivery;
   const ready=state==='READY';
   add('h3','Temporal delivery');
   add('p',(mode==='MTLS'?'Private service':'Bundled local service')+' · '+
    (ready?'Worker ready':state==='STARTING'?'Starting worker…':'Worker unavailable'));
   if(last){
    const outcome={QUEUED:'Waiting for the worker',RUNNING:'In progress',NOT_SENT:'No confirmed write',
     RETAINED:'Change retained',RESTORED:'Restoration verified',RECOVERED_FAILURE:'Failed change restored',
     UNCONFIRMED:'Unconfirmed. Check the device and journal before retrying.'};
    add('p','Last '+(last.op==='deploy'?'deployment':'rollback')+' · '+new Date(last.created).toLocaleString()+' · '+outcome[last.stage]);
   }
   if(!ready)add('p','Writes are paused. Check again after startup or restart the controller after restoring Temporal connectivity.');
   action('Refresh delivery status','status',{});
  }
  if(status==='SETUP'){setup();return}
  if(status==='AVAILABLE'){
   add('p','No pending deployment on '+r.management+'.');
   if(change)action('Check on enrolled BIG-IP','review',{change});
   return;
  }
  if(status==='DISPATCHING'||status==='RESTORING'){
   add('h3',status==='DISPATCHING'?'Deployment unconfirmed':'Rollback unconfirmed');
   add('p','BIG-IP '+r.management+' · Journal stage '+status);
   add('p','The journal cannot confirm which changes are currently active.');
   if(ldap){add('strong','Detached LDAP test');add('pre',ldap107.preview)}
   else if(sig){add('strong','Reviewed signature settings');add('pre',wafSignature107.preview)}
   else if(graph){add('strong','Reviewed policy and service');add('pre',wafGraph107.preview)}
   else if(file){add('strong','Reviewed configuration file');add('pre',file.merge)}
   else if(fileToken(r.change))add('p','Unrecognized configuration file. Check the controller version.');
   else if(typeof r.change==='string'&&r.change){add('strong','Reviewed change');add('pre',r.change)}
   if(typeof r.undo==='string'&&r.undo){add('strong','Reviewed rollback');add('pre',r.undo)}
   if(link)add('p','GTM can save the link and data center automatically. Compare bigip_gtm.conf with the recorded baseline.');
   if(request)add('p','Check the detached policy, both items, ending agent and generated APM customization objects before recovery.');
   add('p','Do not run these commands or retry a write. Preserve the journal and compare it with the running configuration and service health.');
   return;
  }
  if(status==='REVIEWED'&&r.change!==change){
   add('h3','Proposal changed');
   add('p','The reviewed transaction does not match this revision. Recheck the original plan.');return;
  }
  const fixed=ve107Command(change);
  if((status==='REVIEWED'&&fixed&&r.undo!==fixed.undo)||
    (status==='RETAINED'&&ldap&&r.undo!==ldap107.undo)||
    (status==='RETAINED'&&sig&&r.undo!==wafSignature107.undo)||
    (status==='RETAINED'&&graph&&r.undo!==wafGraph107.undo)||
    (status==='RETAINED'&&r.change===attachment107.change&&r.undo!==attachment107.undo)||
    (status==='RETAINED'&&fileToken(r.change)&&(!file||r.undo!==file.undo))){
   add('h3','Recovery plan changed');
   add('p','The reviewed rollback differs from the tested recovery commands. Check deployment status before continuing.');
   return;
  }
  add('h3',({REVIEWED:'Ready for live approval',RETAINED:'Running configuration changed',RESTORED:'Configuration and service restored',
   RECOVERED_FAILURE:'Deployment failed and was rolled back'})[status]||'Unconfirmed deployment');
  add('p','BIG-IP '+r.management+' · HTTP service '+r.service);
  if(status==='REVIEWED'||status==='RETAINED'){
   add('strong',file?'Configuration file':'Change');add('pre',ldap?ldap107.preview:sig?wafSignature107.preview:graph?wafGraph107.preview:file?.merge??r.change);
   add('strong','Rollback');add('pre',r.undo);
   if(status==='REVIEWED'&&target&&target!==r.management){
    add('p','This controller is enrolled for a different BIG-IP. Return to Targets and check the management address.');
   }else if(status==='REVIEWED'&&r.change===change){
    add('p',ldap?
     'MCPD checked the fixed declaration on this device. Creation uses a fresh synthetic value. Studio validates deletion against the resulting state before retention. This does not check sign-in.':link?
     'MCPD validated the merge file. Studio must check both new objects and validate deletion of the link before its data center.':
     request?
     'MCPD validated the merge file. Studio must check the detached policy, both items, ending agent and generated customization objects before validating the four rollback commands. Leave the policy unattached.':
     file?
     'MCPD validated the merge file. The lab verified recovery separately. After creation, Studio must confirm the new state and validate the rollback command before retaining the change.':
     sig?
     'The installed vendor revision and empty inventory match. MCPD has not validated the import on this target. Studio must check the effective rule, export, policy mode and deletion after import.':
     graph?
     'MCPD checked the policy declaration. The service check requires the newly created policy. Studio checks its identity, the service fields and both recovery stages before retaining the change. The general offline model still requires review.':
     fixed?.family==='waft'?
     'MCPD checked a read-only declaration. Studio will create the detached policy directly, compare its identity and mode in TMSH and the export, then validate removal. Policy content and traffic remain untested.':
     fixed?.separate?
     'MCPD validated creation. The lab verified recovery separately. After creation, Studio must confirm the new state and validate the rollback commands before retaining the change.':
     fixed||r.risks?.some(item=>item.code==='SCOPED_FIELDS')?
     'Studio checked the selected fields and their inverse. MCPD validated the change and combined rollback. The configured service probe passed.':
     'Strict Rust and WebAssembly checks passed. MCPD validated the change and combined rollback. The service is healthy.');
    for(const risk of r.risks)add('p',risk.reason);
    const effect=ldap?'The test uses a private temporary file on the appliance. The encrypted value remains in the running configuration until rollback.':sig?'This imports a new policy. Rollback removes the entire policy.':link?'GTM automatically saves both objects to bigip_gtm.conf.':'This changes the running configuration only.';
    add('p','Approval expires in five minutes. '+effect+' Confirm the target, maintenance window and '+(r.probeChanges?'expected service response change.':'expected service response.'));
    if(!delivery||delivery.state==='READY')action('Approve and deploy to '+r.management,'deploy',{receipt},
     {receipt,change,undo:r.undo,management:r.management,service:r.service});
   }else if(status==='RETAINED'){
    add('p',ldap?
     'Studio verified an encrypted field and checked deletion of the new test server. Keep the server unattached. The service probe does not test LDAP.':link?
     'GTM saved both objects in bigip_gtm.conf. Rollback must restore the original file and running configuration. The service check does not test the gateway.':
     sig?
     'Studio confirmed signature 200104718 enabled with staging off and validated deletion. Leave the policy unattached. The service check does not verify traffic enforcement.':
     graph?
     'Studio checked the transparent policy, selected service fields and rollback. The health probe does not verify WAF traffic behavior. Rollback removes the six new service objects, then the new policy.':
     request?
     'Readback and service checks passed at deployment. The startup configuration is unchanged. No authentication, session or request behavior was tested. Leave the policy unattached.':
     'Readback and service checks passed at deployment. The startup configuration is unchanged.');
    if(!delivery||delivery.state==='READY')action('Roll back on '+r.management,'rollback',{receipt});
   }
  }else if(status==='RECOVERED_FAILURE')add('p','Studio restored the original state and confirmed service recovery after a failed '+(r.reason==='SERVICE'?'service':'readback')+' check.');
  else if(status!=='RESTORED')add('p','Inspect the device and the private deployment journal before another write.');
 }
 // A raw verifier input must never select a file by pasting its lookup ID.
 // Keep journal access available independently of new review eligibility.
 if(typeof change==='string'&&change.trim()===ldap107.change&&
    (selection!==ldap107||ve107Command(change)!==selection||ve107Proposal(selection.rows)!==selection)){
  add('p','Use the fixed AAA server selection in the wizard for the detached LDAP test.');
  change=null;
 }
 if(typeof change==='string'&&change.trim()===wafSignature107.change&&
    (selection!==wafSignature107||ve107Command(change)!==selection||ve107Proposal(selection.rows)!==selection)){
  add('p','Use the fixed Signature settings selection in the wizard to review this change.');
  change=null;
 }
 if(typeof change==='string'&&change.trim()===wafGraph107.change&&
    (selection!==wafGraph107||ve107Command(change)!==selection||ve107Proposal(selection.rows)!==selection)){
  add('p','Use the fixed Policy attachment selection in the wizard to review this change.');
  change=null;
 }
 if(fileToken(change)&&(!selection?.merge||selection.id!==change||ve107Proposal(selection.rows)!==selection)){
  add('p','Choose an available fixed configuration in the wizard to request a new file review.');
  change=null;
 }
 if(typeof change==='string'&&change.trim()===attachment107.change&&
    (selection?.family!=='attach'||ve107Command(change)!==selection||ve107Proposal(selection.rows)!==selection)){
  add('p','Use the fixed Rule attachment selection in the wizard to review this change.');
  change=null;
 }
 if(change){
  add('h3','Live deployment');
  add('p','Check this transaction against the enrolled standalone BIG-IP. Review its actual rollback before deploying. This check makes no changes.');
  action('Check on enrolled BIG-IP','review',{change});
 }else action('Check deployment status','status',{});
}
