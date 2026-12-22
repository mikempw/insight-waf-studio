// Fixed isolated two-tier lab fixture. A healthy pool alone cannot prove failback.
export function observePriority(text,traffic){
 const groups=[...text.matchAll(/^\s*Priority Groups\s*:\s*(\d+)\/(\d+)\/(\d+)\s+\(highest\/current\/lowest\)\s*$/gm)];
 if(groups.length!==1||groups[0][1]!=='10'||groups[0][3]!=='5'||!['5','10'].includes(groups[0][2]))
  throw Error('Expected one priority 10/5 lab pool');
 if(!/^[AB]{8}$/.test(traffic))throw Error('Incomplete origin sample');
 return {current:Number(groups[0][2]),traffic};
}
export function recovered(probes){
 return probes.length>=2&&probes.slice(-2).every(p=>p.current===10&&p.traffic==='AAAAAAAA');
}
