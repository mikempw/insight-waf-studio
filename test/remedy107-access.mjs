// Fixed, discarded transactions only. Start each row with the object absent.
// Check forward + inverse in a fresh transaction only after CLEAN. A single
// policy object cannot establish the complete agent graph or listener behavior.
// https://clouddocs.f5.com/cli/tmsh-reference/v15/modules/apm/apm_policy_access-policy.html
// https://clouddocs.f5.com/cli/tmsh-reference/v15/modules/apm/apm_aaa_ldap.html
const directory='apm aaa ldap /Common/qa_directory';
const request='apm policy access-policy /Common/qa_request';
const direct='use-pool disabled address 192.0.2.17';
const pair=(id,key,options)=>[id,'create '+key+' '+options,'delete '+key];

export function accessRemedies(){
 if(arguments.length)throw Error('ACCESS_REMEDY_SCOPE');
 return [
  // Repeat the rejected 01071175:3 control and add only the synthetic DN.
  // No bind value, directory query, password placeholder or authentication.
  pair('ldap-address',directory,direct),
  pair('ldap-dn',directory,direct+' admin-dn cn=reader,dc=example,dc=invalid'),
  // This is the recorded invalid type control. The longer forms below
  // are spelling probes. The LTM listener field in rc30-topics.json is
  // per-flow-request-access-policy, which does not prove an APM type enum.
  pair('request-control',request,'type per-request'),
  pair('request-flow-access',request,'type per-flow-request-access-policy'),
  pair('request-flow-policy',request,'type per-flow-request-policy'),
  pair('request-flow',request,'type per-flow-request'),
  pair('request-access',request,'type per-request-access-policy')
 ];
}
