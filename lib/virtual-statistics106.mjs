// Read-only QA comparison. The caller supplies a trusted digest of the
// isolated target, boot and unchanged fixture generation on each read.
// Each complete client batch makes 16 independent HTTP connections.
export const virtualStatisticsCommand='tmsh -q show ltm virtual /Common/qa_vip raw field-fmt';
const virtual='/Common/qa_vip';
function check(ok,code='VIRTUAL_STATISTICS'){if(!ok)throw Error(code)}
function count(value){
 check(typeof value==='string'&&/^(?:0|[1-9]\d{0,19})$/.test(value));
 const n=BigInt(value);
 check(n<=18446744073709551615n);
 return n;
}

// One virtual server only. Preserve decimal text across JSON without
// rounding 64-bit counters. Never return a raw TMSH record or its values
// outside the explicit counter projection.
export function parseVirtualStatistics(text){
 check(typeof text==='string'&&text.length>0&&text.length<=65536);
 const raw=text.replaceAll('\r\n','\n');
 check(!/[^\t\n\x20-\x7e]/.test(raw));
 const lines=raw.trim().split('\n');
 check(/^ltm virtual (?:\/?Common\/)?qa_vip \{$/.test(lines.shift())&&lines.pop()==='}');
 const fields=new Map();
 for(const line of lines){
  const field=/^[ \t]+([a-zA-Z0-9._-]+)[ \t]+([^{} \t][^{}\t]*)$/.exec(line.trimEnd());
  check(field&&!fields.has(field[1]));
  fields.set(field[1],field[2]);
 }
 if(fields.has('name'))check(/^(?:\/?Common\/)?qa_vip$/.test(fields.get('name')));
 const value=name=>count(fields.get(name)).toString();
 return Object.freeze({virtual,requests:value('tot-requests'),connections:value('clientside.tot-conns'),
  current:value('clientside.cur-conns')});
}

function projection(record){
 check(record&&Object.keys(record).sort().join(',')==='connections,current,requests,virtual'&&record.virtual===virtual);
 const requests=count(record.requests),connections=count(record.connections),current=count(record.current);
 check(current<=connections);
 return {requests,connections,current};
}

export function compareVirtualStatistics({before,after,samples,beforeEpoch,afterEpoch,expected='A'}){
 const first=projection(before),last=projection(after);
 const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
 check(digest(beforeEpoch)&&digest(afterEpoch),'STATISTICS_EPOCH');
 // Two named controls can share one counter interval. Require both exact
 // batches. A single aggregate cannot establish their individual deltas.
 const pair=samples&&typeof samples==='object'&&!Array.isArray(samples)&&
  Object.keys(samples).sort().join(',')==='plain,traced';
 const batches=pair?[samples.plain,samples.traced]:[samples];
 check(batches.every(s=>typeof s==='string'&&/^[AB?]{16}$/.test(s))&&
  (expected==='A'||expected==='B'),'STATISTICS_SAMPLES');
 const observed=batches.join(''),total=String(observed.length);
 const findings=[];
 // A decrease can reflect a reset, replacement or rollover. Do not guess
 // traffic counts across epochs or attempt to clear the service counters.
 const epoch=beforeEpoch===afterEpoch;
 if(!epoch)findings.push('EPOCH_CHANGE');
 const reset=last.requests<first.requests||last.connections<first.connections;
 if(reset)findings.push('COUNTER_DECREASE');
 const delta=field=>epoch&&!reset?(last[field]-first[field]).toString():null;
 const requests=delta('requests'),connections=delta('connections');
 if(first.current||last.current)findings.push('OPEN_CONNECTIONS');
 if(requests!==null&&requests!==total)findings.push('REQUEST_COUNT');
 if(connections!==null&&connections!==total)findings.push('CONNECTION_COUNT');
 const failed=[...observed].filter(x=>x==='?').length;
 const unexpected=[...observed].filter(x=>x!=='?'&&x!==expected).length;
 if(failed)findings.push('CLIENT_FAILURE');
 if(unexpected)findings.push('UNEXPECTED_ORIGIN');
 return {status:findings.length?'HOLD':'MATCH',virtual,findings,
  requestDelta:requests,connectionDelta:connections,clientFailures:failed,unexpectedOrigins:unexpected,
  readOnly:true,productionApproved:false,deploymentEnabled:false};
}
