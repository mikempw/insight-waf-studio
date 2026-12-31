// Selection metadata only. IDs are internal lookup tokens, never TMSH.
// The controller must independently bind the file, target and inverse.
export const pairedFileFamilies=Object.freeze(['rule','template','lsn','napt','fps','link','request']);

function fixed(family,kind,object,value,labels,body,scope){
 const key=kind+' '+object;
 const choices=labels.map(([module,task])=>Object.freeze({file107:true,module,task,object,value}));
 return Object.freeze({family,id:'studio-file107-'+family,key,merge:key+' '+body+'\n',
  undo:'delete '+key,scope,choices:Object.freeze(choices)});
}

export const file107Entries=Object.freeze([
 fixed('rule','ltm rule','/Common/qa_rule','HTTP_REQUEST',
  [['ltm','iRule'],['irules','Rule reference']],
  '{\n    when HTTP_REQUEST { return }\n}',
  'Both labels select one detached return-only HTTP_REQUEST rule. No listener attachment, traffic change or custom Tcl is included.'),
 fixed('template','sys application template','/Common/qa_template','qa',
  [['app','Template']],
  '{ description qa actions { definition { implementation { return } } } }',
  'One detached template with a return-only definition. No presentation, application service, variable or generated object is included.'),
 fixed('lsn','ltm lsn-pool','/Common/qa_lsn','192.0.2.0/28',
  [['cgnat','LSN pool']],'{ members { 192.0.2.0/28 } }',
  'One detached CGNAT pool on an unused documentation subnet. No listener, subscriber or session is included.'),
 fixed('napt','ltm lsn-pool','/Common/qa_lsn','192.0.2.0/28',
  [['cgnat','Translation settings']],
  '{ mode napt members { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100 }',
  'One detached NAPT pool on an unused documentation subnet. Translation ports are 4000 through 5000 and the client connection limit is 100. No traffic is included.'),
 fixed('fps','security anti-fraud profile','/Common/qa_fraud','qa',
  [['fps','Protection profile']],'{ description qa }',
  'One detached FPS profile with description qa. No listener attachment, alert delivery or traffic protection is included.'),
 Object.freeze({
  family:'link',id:'studio-file107-link',key:'gtm link /Common/qa_link',
  merge:'gtm datacenter /Common/qa_dc { description qa }\n'+
   'gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n',
  undo:'delete gtm link /Common/qa_link\ndelete gtm datacenter /Common/qa_dc',
  scope:'Create the data center first, then the link. Start with no GTM links or data centers. GTM automatically saves this change to bigip_gtm.conf. Rollback removes the link before the data center. Gateway reachability, monitoring and traffic failover require separate tests.',
  choices:Object.freeze([Object.freeze({file107:true,module:'lc',task:'Link',object:'/Common/qa_link',value:'/Common/qa_dc'})])
 }),
 Object.freeze({
  family:'request',id:'studio-file107-request',key:'apm policy access-policy /Common/qa_request',
  merge:'apm policy agent ending-reject /Common/qa_request_reject_ag { }\n'+
   'apm policy policy-item /Common/qa_request_reject { agents { /Common/qa_request_reject_ag { type ending-reject } } caption Reject item-type ending }\n'+
   'apm policy policy-item /Common/qa_request_start { caption Start rules { { caption fallback next-item /Common/qa_request_reject } } }\n'+
   'apm policy access-policy /Common/qa_request { type per-rq-policy default-ending /Common/qa_request_reject items { /Common/qa_request_start { } /Common/qa_request_reject { } } start-item /Common/qa_request_start }\n',
  undo:'delete apm policy access-policy /Common/qa_request\ndelete apm policy policy-item /Common/qa_request_start\n'+
   'delete apm policy policy-item /Common/qa_request_reject\ndelete apm policy agent ending-reject /Common/qa_request_reject_ag',
  scope:'One detached per-request policy with a single path from Start to Reject. Leave it unattached. Rollback removes the policy, both items and the ending agent in that order. No authentication, session or request behavior was tested.',
  choices:Object.freeze([Object.freeze({file107:true,module:'apm',task:'Per-request policy',object:'/Common/qa_request',value:'per-rq-policy'})])
 })
]);

export function file107Form(module,task){
 if(arguments.length!==2)return null;
 return file107Entries.find(entry=>entry.choices.some(r=>r.module===module&&r.task===task))??null;
}
export function file107Dispatch(id){
 if(arguments.length!==1)return null;
 return file107Entries.find(entry=>entry.id===id)??null;
}

// Require an explicit single fixed selection. A preview or editable row
// cannot provide a command, declaration, identity or replacement inverse.
export function file107Proposal(rows){
 if(arguments.length!==1||!Array.isArray(rows)||Object.getPrototypeOf(rows)!==Array.prototype||
    rows.length!==1||Reflect.ownKeys(rows).length!==2)return null;
 const input=Object.getOwnPropertyDescriptor(rows,'0')?.value;
 if(!input||typeof input!=='object'||Object.getPrototypeOf(input)!==Object.prototype)return null;
 const keys=Reflect.ownKeys(input);
 return file107Entries.find(entry=>entry.choices.some(expected=>
  keys.length===Object.keys(expected).length&&Object.entries(expected).every(([key,value])=>{
   const field=Object.getOwnPropertyDescriptor(input,key);
   return field?.enumerable===true&&field.value===value;
  })))??null;
}
