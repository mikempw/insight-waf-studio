// Browser requests review only. No transport details or device credentials.
const reasons={
 ENGINE:'Use the tested operator package, paired evidence and executable Rust engine.',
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
 MCPD_REJECTED:'MCPD did not confirm the transaction and its reversal. Check dependencies on the device.',
 SERVICE:'The enrolled service failed its health check.',
 DRIFT:'The device changed. Verify the new state before approving again.',
 PENDING:'Check the last deployment and restore it before making another change.',
 EXPIRED:'The five-minute review expired. Check the target again.',
 BUSY:'Another operator request is running. Check deployment status shortly.'
};
export function planActions(parent,api,change,current=()=>true,target=null){
 const panel=document.createElement('section');
 panel.className='planVerify livePlan';
 panel.setAttribute('aria-label','Live deployment');
 panel.setAttribute('aria-live','polite');
 parent.append(panel);
 const add=(tag,text)=>{
  const e=document.createElement(tag);
  e.textContent=text;panel.append(e);return e;
 };
 function action(label,op,args){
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
    show(result);
   }catch(e){
    panel.replaceChildren();
    const code=/\(([A-Z_]+)\)/.exec(e.message)?.[1];
    const reason=reasons[code]||(code?.startsWith('RUST_')?reasons.RUST_REJECTED:null);
    add('h3','Deployment needs attention');
    add('p',e.message+' '+(reason||'Check controller enrollment, connectivity and the last recorded state.'));
    if(op==='deploy'||op==='rollback')add('p','Do not retry an uncertain write. Check the journal first.');
    action('Check deployment status','status',{});
   }
  };
 }
 function show(r){
  const {receipt,status}=r;
  if(status==='AVAILABLE'){
   add('p','No pending deployment on '+r.management+'.');
   if(change)action('Check on enrolled BIG-IP','review',{change});
   return;
  }
  if(status==='REVIEWED'&&r.change!==change){
   add('h3','Proposal changed');
   add('p','The reviewed transaction does not match this revision. Recheck the original plan.');return;
  }
  add('h3',({REVIEWED:'Ready for live approval',RETAINED:'Running configuration changed',RESTORED:'Configuration and service restored',
   RECOVERED_FAILURE:'Deployment failed and was rolled back'})[status]||'Unconfirmed deployment');
  add('p','BIG-IP '+r.management+' · HTTP service '+r.service);
  if(status==='REVIEWED'||status==='RETAINED'){
   add('strong','Change');add('pre',r.change);
   add('strong','Rollback');add('pre',r.undo);
   if(status==='REVIEWED'&&target&&target!==r.management){
    add('p','This controller is enrolled for a different BIG-IP. Return to Targets and check the management address.');
   }else if(status==='REVIEWED'&&r.change===change){
    add('p','Strict Rust and WebAssembly checks passed. MCPD validated the change and combined rollback. The service is healthy.');
    for(const risk of r.risks)add('p',risk.reason);
    add('p','Approval expires in five minutes. This changes the running configuration only. Confirm the target, maintenance window and '+(r.probeChanges?'expected service response change.':'expected service response.'));
    action('Approve and deploy to '+r.management,'deploy',{receipt});
   }else if(status==='RETAINED'){
    add('p','Readback and service checks passed at deployment. The startup configuration is unchanged.');
    action('Roll back on '+r.management,'rollback',{receipt});
   }
  }else if(status==='RECOVERED_FAILURE')add('p','Studio restored the original state and confirmed service recovery after a failed '+(r.reason==='SERVICE'?'service':'readback')+' check.');
  else if(status!=='RESTORED')add('p','Inspect the device and the private deployment journal before another write.');
 }
 if(change){
  add('h3','Live deployment');
  add('p','Check this transaction against the enrolled standalone BIG-IP. Review its actual rollback before deploying. This check makes no changes.');
  action('Check on enrolled BIG-IP','review',{change});
 }else action('Check deployment status','status',{});
}
