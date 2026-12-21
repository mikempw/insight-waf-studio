// Counts can rule out a test path. They cannot establish reachability or authorize changes.
export function readinessReport(output){
 const pattern=/^config-space ([01])\nlinks (\d+) (\d+)\nnet vlan (\d+)\nnet self (\d+)\nltm virtual (\d+)\nltm pool (\d+)\nltm node (\d+)\ncm device (\d+)\ncm device-group (\d+)\nUNCHANGED\n$/;
 const parsed=pattern.exec(output);
 if(!parsed)throw Error('Incomplete readiness inventory');
 const counts=parsed.slice(1).map(Number);
 const [space,interfaces,up,vlans,selfIPs,virtuals,pools,nodes,devices,failoverGroups]=counts;
 if(!counts.every(Number.isSafeInteger)||!interfaces||up>interfaces||!devices)throw Error('Inconsistent inventory');
 const holds=[];
 if(!space)holds.push('CONFIG_FILESYSTEM_FULL');
 if(!up)holds.push('NO_ACTIVE_LINK');
 if(!vlans||!selfIPs)holds.push('NO_DATA_NETWORK');
 if(!virtuals||!pools||!nodes)holds.push('INCOMPLETE_LTM_SERVICE');
 if(devices<2||!failoverGroups)holds.push('NO_FAILOVER_PAIR');
 return {result:'INSPECTED',unchanged:true,proposalVerified:false,runtimeVerified:false,
   configSpaceAvailable:Boolean(space),interfaces,up,vlans,selfIPs,virtuals,pools,nodes,devices,failoverGroups,holds,
   outcome:holds.length?'BLOCKED':'REQUIRES_TRAFFIC_TEST'};
}
