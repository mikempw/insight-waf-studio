// Read-only. No reconstructed digest can be used as a recovery receipt.
import assert from 'node:assert/strict';

export function diagnose(target,first,runtime,last){
 assert.equal(first,last);
 assert.equal(runtime,'EMPTY '+target.mac);
 assert.match(target.running,/^[a-f0-9]{64}$/);
 assert.match(target.modules,/^(asm|apm),ltm$/);
 const prefix=target.mac+' '+target.modules+' 17.5.1.6 0.0.25 nominal Standalone ';
 assert.ok(first.startsWith(prefix));
 const fields=/^([a-f0-9]{64}) [a-f0-9]{64} [a-f0-9]{64}\n([a-f0-9]{64}|UNCLASSIFIED) (NONE|PRESENT|INCONSISTENT)$/.exec(first.slice(prefix.length));
 assert.ok(fields);
 const [,raw,comparison,resolvers]=fields;
 const historicalBaselineMatched=raw===target.running;
 const reason=historicalBaselineMatched?'RAW_MATCH':
  comparison===target.running?'SOFTWARE_UPDATE_STATUS_ONLY':'UNEXPLAINED_DRIFT';
 return {modules:target.modules,historicalBaselineMatched,reason,resolvers};
}

export function driftReport(profiles){
 assert.equal(profiles.length,2);
 assert.deepEqual(profiles.map(r=>r.modules).sort(),['apm,ltm','asm,ltm']);
 return {result:'OBSERVED',purpose:'diagnose-drift',version:'17.5.1.6',build:'0.0.25',
  profiles,unchanged:true,quarantines:2,status:'HOLD',historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
