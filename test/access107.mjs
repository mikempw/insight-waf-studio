// Fixed validation-only inputs for the disposable APM lab. Before each
// case the supervisor must verify object absence, provisioning and the
// default log setting. Discard the forward batch, then use a fresh batch
// for forward + inverse only when the first verdict was CLEAN. Never run
// a proposed delete against retained state from these fixtures.
import {createHash} from 'node:crypto';
import {reviewOnly} from '../public/access-operations.mjs';

const check=ok=>{if(!ok)throw Error('ACCESS_107_SCOPE')};
const [policy,profile]=reviewOnly;
const pair=[policy.compile(policy),profile.compile(profile)];
const swg='create apm profile access /Common/qa_swg type swg-explicit';
const directory='create apm aaa ldap /Common/qa_directory use-pool disabled address 192.0.2.17';
const request='create apm policy access-policy /Common/qa_request type ';
function batch(id,...forward){
 const keys=forward.map(line=>{
  const match=/^create (apm (?:policy access-policy|profile access|aaa ldap) \/Common\/qa_[a-z]+) [a-zA-Z0-9_.\/{} -]{1,240}$/.exec(line);
  check(match);
  return match[1];
 });
 check(new Set(keys).size===keys.length);
 return [id,forward,keys.reverse().map(key=>'delete '+key)];
}
const controls=[
 // Original missing-edge controls from the initial 1.06 survey.
 batch('access-policy-only',pair[0]),
 batch('access-profile-only','create apm profile access /Common/qa_ap log-settings add { /Common/default-log-setting }'),
 // The two wizard rows are a dependency pair. Test an explicit profile
 // type separately using the type from rc29-apm-session.conf.
 batch('access-pair',...pair),
 batch('access-ltm-apm',pair[0],pair[1].replace(' access-policy ',' type ltm-apm access-policy ')),
 // Compare the address-only RC.29 shape to the direct server spelling.
 // No credential, directory query, transport or login is exercised.
 batch('ldap-address-only','create apm aaa ldap /Common/qa_ldap address 192.0.2.22'),
 batch('ldap-direct',directory),
 // The recorded type names per-request and per-request-policy both
 // stopped in staging. These two alternatives are spelling probes only.
 batch('request-perflow',request+'perflow'),
 batch('request-per-flow',request+'per-flow'),
 // Recheck the original SWG input on the provisioning under test and
 // then add the same policy and log-setting edges as the APM wizard.
 batch('swg-profile-only',swg),
 batch('swg-linked',pair[0],swg+' access-policy /Common/qa_access log-settings add { /Common/default-log-setting }')
];
export function accessVectors(){
 check(arguments.length===0);
 return structuredClone(controls);
}
export function accessScope(){
 check(arguments.length===0);
 return createHash('sha256').update(JSON.stringify(controls)).digest('hex');
}
