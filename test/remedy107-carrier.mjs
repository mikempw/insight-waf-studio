// Fixed inputs for a validate-only survey. Each pair starts from the same
// baseline. No command here provisions a module or creates a data center.
// The LC router case requires /Common/qa_dc. Its absence is a negative
// control. A staging refusal alone cannot establish which option failed.
const pair=(id,target,options='')=>[
 id,'create '+target+(options?' '+options:''),'delete '+target
];
const link='gtm link /Common/qa_link';
const lsn='ltm lsn-pool /Common/qa_lsn';
const fps='security anti-fraud profile /Common/qa_fraud';
const pem='pem policy /Common/qa_subscriber';
const members='members add { 192.0.2.0/28 }';
const range='mode napt '+members+' translation-port-range ';
const limit=' client-connection-limit 100';

export function carrierRemedies(){
 if(arguments.length)throw Error('CARRIER_SURVEY_SCOPE');
 return [
  pair('link-description',link,'description qa'),
  pair('link-datacenter',link,'datacenter /Common/qa_dc'),
  pair('link-router',link,'datacenter /Common/qa_dc router-addresses add { 192.0.2.36 }'),
  pair('lsn-members',lsn,members),
  // The TMSH 17.0 lsn-pool create reference uses low:high. Preserve the
  // original spelling as a control and change only the range separator.
  pair('lsn-napt-control',lsn,range+'4000-5000'+limit),
  pair('lsn-napt',lsn,range+'4000:5000'+limit),
  pair('fps-default',fps),
  pair('fps-description',fps,'description qa'),
  pair('pem-status',pem,'status enabled'),
  pair('pem-gate',pem,'status enabled rules add { qa_gate { precedence 10 gate-status enabled } }')
 ];
}
