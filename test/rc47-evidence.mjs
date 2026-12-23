import assert from 'node:assert/strict';
const ntp='b5d2b70a8212a373d473a79e779731fe0fa7f9678eeca260ca8d5f5e96d09f01';
const analytics='e2f91297cb8f4652c371b0096832815d47bb4454c688302e055e4bf465778155';
const sslo='069248e5f8664ec684007a78876d974727014ba5ce8e0de517c868bf084b2aab';
const schedule='20621c3205486d8784a48b605948491483e7badd86c4e90b5f578f48ab4c857a';
const results=[
 ['asm,ltm,urldb',schedule,'verify-only','matched','With URLDB provisioned, the VE disabled the schedule, read it back and restored status true. The complete listing matched. The earlier ModuleNotLicensed prompt still requires investigation before relying on downloads.'],
 ['asm,ltm',ntp,'transaction','matched','The VE applied the NTP server list, read it back and restored servers none. The complete running listing matched. Time synchronization was not tested.'],
 ['asm,ltm',schedule,'transaction','matched','The VE disabled the download schedule, read it back and restored status true. The complete running listing matched. This does not test URL database downloads.'],
 ['asm,ltm',analytics,'transaction','residue','Restoring the three fields left an empty analytics global-settings entry. A repeat with that entry already present restored the complete listing. Block first use without a rehearsed recovery of the original baseline.'],
 ['asm,ltm',sslo,'transaction','residue','The VE reached nominal SSLO and returned to active with SSLO disabled. The inverse left an empty sys provision sslo entry. Provisioning interrupted availability. Require a maintenance window and separate recovery.'],
 ...['asm,ltm,sslo','asm,avr,cgnat,ltm,pem,sslo'].map(group=>[group,sslo,'unchanged','unchanged','The requested level was already nominal. Recheck the current level and omit the redundant change. Do not disable a previously enabled module as an inverse.'])
];
export function attachPlatform(cases){
 for(const [modules,digest,prior,outcome,detail] of results){
  const row=cases.get('17.5.1.6/0.0.25/'+modules+'/'+digest);
  assert.ok(row&&row.modules===modules&&row.nativeRecovery?.method===prior&&
   row.status==='ACCEPTED'&&row.rollback===0&&row.verdict==='REVIEW'&&!row.platformExercise);
  row.platformExercise={outcome,detail};
 }
}
