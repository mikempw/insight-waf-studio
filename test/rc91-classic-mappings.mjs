// Numbering follows the original 194-entry slices, before any UI grouping.
// No best-match substitution. Every specific pair is checked by the audit.
import {prepareFull,selectCases} from './ve-corpus.mjs';

export async function classicMappings(){
 await prepareFull();
 const rows=[];
 const slices=Array.from({length:6},(_,i)=>selectCases('rc88-full-asm-'+i));
 const get=n=>slices[Math.floor(n/194)][n%194].text;
 function add(n,to,advice){
  rows.push({part:Math.floor(n/194),index:n%194,change:get(n),text:get(to),advice});
 }
 const http='Attach HTTP on the TCP listener. Check HTTP parsing and policy behavior with the backend.';
 const web='Attach Web Security alongside HTTP. Check policy activation and enforcement separately.';
 for(const i of [298,305]){
  add(i,i-3,web);
  add(i+1,i-3,http);
 }
 for(const i of [452,453,454,502,503,504])
  add(i,i-42,'Compare TCP instead of FastHTTP to retain source-address persistence. Review protocol handling and performance.');
 const rule='Use the rule name qa_default instead of all. '+web;
 for(const [i,j] of [[508,721],[509,722],[511,724],[516,728]])add(i,j,rule);
 add(510,721,'Define the missing WAF policy. '+rule);
 add(513,721,'Include the HTTP profile. '+rule);
 add(514,721,'Declare ASM in the LTM policy controls. '+rule);
 add(515,721,'This example adds an explicit ASM enable action. Confirm the intended action first. '+rule);
 add(517,728,'The comparison uses the built-in illegal request logging profile. Verify the actual log destination. '+rule);
 add(521,772,'Give one of the two virtual servers its own destination. Confirm address ownership and routing before using another IP.');
 add(522,187,'Use distinct node addresses or reuse the existing node. Verify which systems actually serve the pool.');
 add(569,187,'Set the Client SSL context to clientside and verify TLS termination.');
 add(579,187,'The example uses automap instead of an unspecified SNAT pool. Check the source address and return route.');
 for(const i of [589,592])add(i,590,'Use a valid positive member ratio. Check the intended traffic weights before choosing 1.');
 add(601,187,'Select a valid virtual server port. This example listens on 443.');
 for(const [i,j] of [[612,721],[613,722],[615,724],[619,728]])add(i,j,web);
 add(620,728,'Use an existing logging profile. Check that the built-in illegal request log is appropriate. '+web);
 for(let n=658;n<=688;n+=2)add(n,731+n-658,web);
 add(689,690,'Set the monitor quorum to a positive count. One of two checks must succeed in this example.');
 add(692,691,'The example requires both listed checks. Supply a third check if the service needs three.');
 add(693,603,'Set a network address and matching prefix. This comparison restricts clients to a /24 instead of requesting /0.');
 add(694,603,'Clear the host bits for a /24 network. For a single client, use a host mask instead.');
 add(696,695,'Use an explicit /32 prefix for a single client.');
 for(const [i,j] of [[704,700],[864,860]])add(i,j,'Choose a supported service-down action. The example uses none. Test failed connections and failover.');
 add(725,721,http);
 for(const start of [987,999,1011,1023])for(let n=start;n<start+6;n++)add(n,n-6,http);
 for(let n=730;n<=760;n+=2)add(n,n+1,http);
 for(const [i,j] of [[805,799],[813,809]])add(i,j,'Choose an explicit TLS renegotiation setting. This example uses '+(i===805?'enabled':'disabled')+'. Confirm that it meets your TLS policy.');
 for(const [index,target,field] of [[832,822,'minimum active members'],[845,835,'slow ramp time'],[872,867,'connection limit'],[881,876,'rate limit'],[904,894,'rate limit source mask'],[919,909,'rate limit destination mask']]){
  for(const n of [index,index+1])add(n,target,'Use an in-range value for the '+field+'. Check the example value against capacity and policy requirements.');
 }
 for(let n=854;n<=859;n++)add(n,848,'Select a valid retry count. Check the effect of one reselection on application timeouts.');
 add(890,883,'Use an explicit rate limit mode. The comparison applies the limit per object. Review client sharing and capacity.');
 add(925,922,'Keep one self IP for this address. A second address needs separate ownership and routing checks.');
 add(1076,1077,'Use the inactive flag to express the intended state. An inactive WAF policy cannot provide enforcement.');
 add(1080,1081,web);
 add(1087,1086,'Replace reserved VLAN tag 4095 with an available tag. The comparison uses 301.');
 add(1109,1110,'List the translation range as a plain member. Remove the empty per-address block.');
 for(const [offset,[i,field]] of [[1131,'address status'],[1133,'automatic last hop'],[1135,'CMP'],[1137,'immediate service-down action'],[1139,'source port handling'],[1141,'port translation']].entries())
  add(i,i+1,'The example sets '+field+' to '+['yes','default','no','none','preserve-strict','disabled'][offset]+'. Check the resulting traffic behavior on a sandbox before use.');
 return rows;
}
