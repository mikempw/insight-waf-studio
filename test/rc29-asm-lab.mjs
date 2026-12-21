// Test-only declarations. No device transport or Studio approval.
import {dual,dualUndo} from './rc29-network.mjs';
export const waf='asm policy /Common/qa_waf';
export const draft='ltm policy /Common/Drafts/qa_bind';
export const published='ltm policy /Common/qa_bind';
export const bound=dual.at(-1).replace('/Common/http { context all }','/Common/http { context all } /Common/websecurity { context all }')+' policies add { /Common/qa_bind }';
export const stages=Object.freeze([
 'create '+waf+' active blocking-mode enabled policy-builder disabled encoding utf-8',
 'publish '+waf,
 'create '+draft+' strategy /Common/first-match controls add { asm } requires add { http } rules add { qa_default { actions add { 0 { asm enable policy /Common/qa_waf } } } }',
 'publish '+draft,
 ...dual.slice(0,-1),bound
]);
export const rollback=Object.freeze([ ...dualUndo,'delete '+published,'delete '+waf ]);
export const declaration=[
 waf+' { active blocking-mode enabled policy-builder disabled encoding utf-8 }',
 published+' { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_waf } } } } strategy /Common/first-match }',
 'net vlan /Common/qa_client { tag 3290 interfaces { 1.1 { untagged } } }',
 'net vlan /Common/qa_server { tag 3291 interfaces { 1.2 { untagged } } }',
 'net self /Common/qa_front { address 198.18.77.1/29 vlan /Common/qa_client allow-service none }',
 'net self /Common/qa_back { address 198.18.78.1/29 vlan /Common/qa_server allow-service none }',
 'ltm node /Common/qa_backend_a { address 198.18.78.4 }',
 'ltm node /Common/qa_backend_b { address 198.18.78.5 }',
 'ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { address 198.18.78.4 } /Common/qa_backend_b:8443 { address 198.18.78.5 } } monitor /Common/http }',
 'ltm virtual /Common/qa_vip { destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles { /Common/tcp { context all } /Common/http { context all } /Common/websecurity { context all } } source-address-translation { type automap } vlans { /Common/qa_client } vlans-enabled policies { /Common/qa_bind { } } }'
].join('\n')+'\n';

export function labRecovery(){
 return Array.from({length:stages.length+1},(_,n)=>{
   const added=stages.slice(4,n).map(s=>s.split(' ').slice(1,4).join(' '));
   const undo=dualUndo.filter(s=>added.includes(s.slice(7)));
   if(n>=3)undo.push('delete '+(n===3?draft:published));
   if(n>=1)undo.push('delete '+waf);
   return undo;
 });
}
