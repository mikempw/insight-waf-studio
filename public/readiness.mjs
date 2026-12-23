// Public release evidence only. Keep device identifiers and private journal data out of this bundle.
export const snapshot={
 release:'RC.73',status:'BLOCKED',deploymentEnabled:false,version:'17.5.1.6',build:'0.0.25',
 quarantines:2,dispositions:0,acceptedBatches:96,currentRuntimeRestorations:0,
 failedAttempts:5,attempts:32,establishedSessionsVerified:false,
 profiles:[
  {modules:'asm,ltm',historicalBaselineMatched:false,reason:'SOFTWARE_UPDATE_STATUS_ONLY',resolvers:'NONE'},
  {modules:'apm,ltm',historicalBaselineMatched:true,reason:'RAW_MATCH',resolvers:'PRESENT'}
 ]
};

// The CLI has the same release requirements plus current controller checks when run with a journal.
export const checks=[
 ['historical_drift','Inventory drift','Keep the original baseline. Check the intended DNS policy, update logs and access to approved update services before repeating the inventory comparison.'],
 ['inventory','Controller journal','Run the release diagnostic on the trusted controller with the original journal. Check for interrupted work and active reservations.'],
 ['recovery','Incident recovery','Obtain an independently signed decision on both lost-key incidents. Preserve both records and demonstrate signed recovery after controller loss.'],
 ['rollback','Rollback','Prove that each operation restores configuration and service, including first use of Analytics and SSLO.'],
 ['continuity','High availability','Track new requests and established connections through peer loss and rejoin. Confirm that exactly one peer is active.'],
 ['adapter','MCP execution','Independently verify the production adapter and confirm that all other writers are excluded throughout execution and rollback.'],
 ['identities','Access and approvals','Test customer sign-in, role revocation, independent approvals and audit history against the customer identity provider.'],
 ['git','Customer Git','Verify branch protections, reviewer requirements, drift detection and rollback references with the hosted provider.'],
 ['fleet','Fleet recovery','Exercise recovery across separate hosts and confirm safe behavior when shared storage fails.'],
 ['operations','Installation and recovery','Verify installation and upgrade, then restore the backup on a separate host and compare the audit history.'],
 ['security','Security review','Obtain an independent security review of the exact release candidate.']
];

function element(tag,text,style){
 const node=document.createElement(tag);
 if(text)node.textContent=text;
 if(style)node.className=style;
 return node;
}

function render(dialog){
 const s=snapshot;
 const top=element('div',null,'rr-top');
 const title=element('h2','Release readiness');
 title.id='readinessTitle';
 const close=element('button','Close');
 close.type='button';
 close.autofocus=true;
 close.addEventListener('click',()=>dialog.close());
 top.append(title,close);
 const body=element('div',null,'rr-body');
 const intro=element('div',null,'rr-hold');
 const label=element('strong','Production deployment blocked');
 const summary=element('p',s.release+' snapshot for TMOS '+s.version+' build '+s.build+'. This offline report shows recorded lab results. It does not check current device or controller state.');
 summary.id='readinessSummary';
 intro.append(label,summary);
 const profiles=element('div',null,'rr-profiles');
 s.profiles.forEach((profile,i)=>{
  const card=element('div',null,'rr-card');
  const name=profile.modules.toUpperCase().split(',').join(' + ');
  card.append(element('h4','VE '+(i+1)+'  /  '+name),
   element('strong',profile.historicalBaselineMatched?'Baseline matched':'Baseline changed',
    profile.historicalBaselineMatched?'rr-match':'rr-drift'),
   element('p',profile.reason==='SOFTWARE_UPDATE_STATUS_ONLY'
    ?'The update check failed. No DNS resolvers were configured. The cause is unconfirmed.'
    :'The recorded inventory matched the original. DNS resolvers were present. Connectivity was untested.'));
  profiles.append(card);
 });
 const evidence=element('ul',null,'rr-evidence');
 for(const [name,detail] of [
  ['Incident review',s.quarantines+' quarantines and '+s.dispositions+' signed dispositions were recorded in RC.65. Both require independent review.'],
  ['Rollback',s.acceptedBatches+' cleanup batches passed MCPD validation in RC.72. The tests discarded all changes before commit. Runtime rollback remains unverified.'],
  ['Failover',s.failedAttempts+' of '+s.attempts+' requests failed in RC.52. Both peers briefly reported active. Established connections were unverified.']
 ]){
  const item=element('li');
  item.append(element('strong',name),element('span',detail));
  evidence.append(item);
 }
 const details=element('details');
 details.append(element('summary','How to resolve the '+checks.length+' release blockers'));
 const list=element('ol');
 for(const [id,name,action] of checks){
  const item=element('li');
  item.append(element('strong',name),element('p',action));
  if(id==='inventory')item.append(element('code','node scripts/release-readiness.mjs --journal "$JOURNAL"'));
  list.append(item);
 }
 details.append(list);
 body.append(intro,element('h3','Recorded lab inventory'),profiles,
  element('h3','Evidence behind the hold'),evidence,details);
 dialog.setAttribute('aria-labelledby',title.id);
 dialog.setAttribute('aria-describedby',summary.id);
 dialog.replaceChildren(top,body);
}

export function readiness(){
 const opener=document.getElementById('openReadiness');
 const dialog=document.getElementById('readinessDialog');
 opener.setAttribute('aria-haspopup','dialog');
 opener.setAttribute('aria-controls',dialog.id);
 opener.addEventListener('click',()=>{
  if(dialog.open)return;
  render(dialog);
  dialog.showModal();
  dialog.scrollTop=0;
 });
}
