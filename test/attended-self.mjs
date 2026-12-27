// Read-only diagnostic for the isolated RC.32 fixture. Raw TMSH output stays
// in the guest pipeline. No field name or value is interpolated into an event.
import {spawnSync} from 'node:child_process';

export const selfProbe=String.raw`set -eo pipefail
tmsh -q -c 'cd /; list net self recursive' </dev/null 2>/dev/null |
LC_ALL=C awk '
 function reject(){bad=1;exit 1}
 NR>512 || length>1024 {reject()}
 !active {
  if($0=="net self Common/qa_front {" || $0=="net self /Common/qa_front {"){
   if(closed)reject()
   active=1
  }else if($1=="net" && $2=="self" && ($3=="Common/qa_front" || $3=="/Common/qa_front"))reject()
  next
 }
 ++rows>64 {reject()}
 nested {
  if($0=="    }"){nested=0;next}
  if($0 !~ /^        / || /[{}]/)reject()
  next
 }
 $0=="}" {closed=1;active=0;next}
 {
  if($0 !~ /^    [a-zA-Z0-9_-]/ || seen[$1]++)reject()
  if($1=="address"){
   if(NF!=2 || $2!="198.18.77.1/29")reject()
   address=1
  }else if($1=="vlan"){
   if(NF!=2 || ($2!="Common/qa_client" && $2!="/Common/qa_client"))reject()
   vlan=1
  }else if($1=="traffic-group"){
   if(NF!=2)reject()
   group=($2=="Common/traffic-group-local-only" || $2=="/Common/traffic-group-local-only")?"SELF_GROUP_LOCAL":"SELF_GROUP_OTHER"
  }else if($1=="allow-service"){
   service=(NF==2 && $2=="none")?"SELF_SERVICE_NONE":"SELF_SERVICE_OTHER"
  }else if($1=="floating"){
   floating=(NF==2 && $2=="disabled")?"SELF_FLOATING_DISABLED":"SELF_FLOATING_OTHER"
  }else if($1=="service-policy")policy=1
  else if($1=="description")description=1
  else if($1=="app-service")app=1
  else other=1
  if(NF==2 && $2=="{")nested=1
  else if(/[{}]/)reject()
 }
 END {
  if(bad || !closed || nested || !address || !vlan)exit 1
  print "SELF_ADDRESS"
  print "SELF_VLAN"
  if(group)print group
  if(service)print service
  if(floating)print floating
  if(policy)print "SELF_POLICY"
  if(description)print "SELF_DESCRIPTION"
  if(app)print "SELF_APP_SERVICE"
  if(other)print "SELF_OTHER"
 }'
`;

const flags=new Set(['SELF_ADDRESS','SELF_VLAN','SELF_GROUP_LOCAL','SELF_GROUP_OTHER','SELF_SERVICE_NONE',
 'SELF_SERVICE_OTHER','SELF_FLOATING_DISABLED','SELF_FLOATING_OTHER','SELF_POLICY','SELF_DESCRIPTION',
 'SELF_APP_SERVICE','SELF_OTHER']);
export function selfFlags(reply){
 const values=reply.stdout?.trim().split('\n')||[];
 if(reply.error||reply.status!==0||values[0]!=='SELF_ADDRESS'||values[1]!=='SELF_VLAN'||
    values.some(v=>!flags.has(v))||new Set(values).size!==values.length||
    ['SELF_GROUP_','SELF_SERVICE_','SELF_FLOATING_'].some(prefix=>values.filter(v=>v.startsWith(prefix)).length>1))
  throw Error('SELF_DIAGNOSTIC_UNCONFIRMED');
 return values;
}
export function selfFacts(guest,stage){
 const reply=spawnSync('/usr/bin/ssh',[...guest,'bash -s'],{encoding:'utf8',timeout:25000,maxBuffer:1024,
  stdio:['pipe','pipe','ignore'],input:selfProbe});
 for(const flag of selfFlags(reply))stage(flag);
}
