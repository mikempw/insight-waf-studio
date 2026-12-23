export function buildNetwork(sha){
const vlan='net vlan /Common/qa_isolated { tag 3290 }';
const self='net self /Common/qa_local { address 198.18.77.1/29 vlan /Common/qa_isolated allow-service none }';
const nodes=['a','b'].map((n,i)=>'ltm node /Common/qa_backend_'+n+' { address 198.18.77.'+(i+2)+' }');
const pool='ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { address 198.18.77.2 } /Common/qa_backend_b:8443 { address 198.18.77.3 } } monitor /Common/https }';
const listener='ltm virtual /Common/qa_vip { destination /Common/198.18.77.4:443 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles { /Common/tcp { context all } /Common/http { context all } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } source-address-translation { type automap } vlans { /Common/qa_isolated } vlans-enabled }';
const complete=[vlan,self,...nodes,pool,listener].join('\n');
const rows={
 vlan,
 self:vlan+'\n'+self,
 missingVlan:self,
 invalidMask:vlan+'\n'+self.replace('/29','/33'),
 overlappingSelf:vlan+'\n'+self+'\n'+self.replace('qa_local','qa_duplicate'),
 complete,
 missingListenerVlan:complete.replace('vlans { /Common/qa_isolated','vlans { /Common/qa_absent'),
 missingPool:complete.replace(pool+'\n',''),
 disabledListener:complete.replace('ip-protocol','disabled ip-protocol'),
 missingMonitor:complete.replace('monitor /Common/https','monitor /Common/qa_absent'),
 oneDisabled:complete.replace('8443 { address','8443 { session user-disabled address'),
 allDisabled:complete.replaceAll('8443 { address','8443 { session user-disabled address'),
};
const networkCases=Object.freeze(Object.entries(rows).map(([module,body])=>{
 const text=body+'\n';
 if(text.includes("'"))throw Error('Unsafe delimiter');
 return Object.freeze({module,index:0,text,sha256:sha(text)});
}));
const networkDigest=sha(JSON.stringify(networkCases));

return {networkCases,networkDigest};
}
