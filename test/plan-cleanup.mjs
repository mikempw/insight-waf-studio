// Emergency cleanup for the fixed, initially empty isolated plan fixture.
// Require its exact recorded dirty state AND the original journal's pre-image.
import {spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {controllerUndo} from './rc49-service.mjs';
import {submitProgram} from '../lib/live-verify.mjs';

const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
export async function cleanupPlans(guest,confirm,grant,root,index){
 const {journal,dirty}=grant.cleanup;
 for(const v of [journal,dirty])assert.match(v,/^[a-f0-9]{64}$/);
 const ref=grant.references[index];
 const db=new DatabaseSync(root+'/trial-'+journal+'-plans'+(index+1)+'.sqlite',{readOnly:true});
 const row=db.prepare("SELECT * FROM changes WHERE target=? AND stage='DISPATCHING'").get(ref.target);
 db.close();
 const p=JSON.parse(row.plan);
 assert.equal(p.change,'create ltm node /Common/studio_trial_node address 192.0.2.167\ncreate ltm pool /Common/studio_trial_pool members add { /Common/studio_trial_node:18081 { } }');
 assert.equal(p.undo,'delete ltm pool /Common/studio_trial_pool\ndelete ltm node /Common/studio_trial_node');
 assert.equal(p.original.split(' ')[4],p.untouched);
 assert.match(p.untouched,/^[a-f0-9]{64}$/);
 const guestFile=read('../lib/plan-guest.sh');
 const script=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  read('../lib/live-guard.sh'),...['probe','interactive','transport-probe'].map(f=>read('../offline/src/'+f+'.sh')),
  submitProgram().replace('(( $# == 1 ))','(( $# == 10 ))'),
  'keys='+quote('ltm node /Common/studio_trial_node|ltm pool /Common/studio_trial_pool'),
  'remove=('+[...p.undo.split('\n'),...controllerUndo].map(quote).join(' ')+')',
  '(',guestFile.split('expected=$first')[0],
  // The temporary backends are down outside isolation. Wait for both monitors
  // to recover, then prove the sole delta from the dirty digest is their state.
  'for i in {1..30};do [[ $(other) = '+p.untouched+' ]] && break; sleep 1;done',
  'expected=$(snapshot) && [[ $(other) = '+p.untouched+' ]] || exit 81',
  'down=$(tmsh -q -c "cd /; list recursive" | sed "/^ltm pool Common\\\\/qa_origin {/,/^}/s/state up/state down/" | digest) || exit 81',
  '[[ "$down" = '+dirty+' ]] || exit 85',
  'guard_submission && batch "${remove[@]}" && guard_submission || exit 82',
  '[[ $(commit_priority "${remove[@]}") = CLEAN ]] || exit 83',
  'now=$(snapshot) && [[ $(awk \'{print $5}\' <<< "$now") = '+ref.running+' ]] || exit 84',
  ')'].join('\n');
 await confirm();
 const r=spawnSync('/usr/bin/ssh',[...guest,'/bin/bash -c '+quote(script)],{stdio:'ignore',timeout:120000});
 if(r.status!==0)console.error('Fixture cleanup hold',r.status);
 assert.equal(r.status,0);
 return {result:'OBSERVED',cleanup:true,productionApproved:false};
}
