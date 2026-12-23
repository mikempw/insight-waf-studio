// Seed the working configuration once. Replay persists baseline and recovery
// state here. Restarting a pod must never roll that state back to the seed.
import {existsSync,readFileSync,writeFileSync,linkSync,unlinkSync,readdirSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
export function initialize(dir,seed){
  const dest=resolve(dir,'live.config.json');
  const fresh=!existsSync(dest);
  if(fresh)assert(readdirSync(dir).every(name=>name==='lost+found'),'Missing configuration on nonempty Replay volume. Restore the backup.');
  const raw=readFileSync(fresh?seed:dest),c=JSON.parse(raw);
  assert(c.mode==='live'&&c.listen_ip==='0.0.0.0'&&c.ui_bind==='0.0.0.0'&&c.ui_port===8443&&
    c.collector_port===6514&&c.simulators.length===1&&c.simulators[0].port===9444&&
    c.sandbox.provisioning.enabled===true&&c.sandbox.recovery_marker==='/var/lib/insight/sandbox-restore-required'&&
    c.production.management.token_env==='INSIGHT_PROD_TOKEN'&&c.sandbox.management.token_env==='INSIGHT_SANDBOX_TOKEN'&&
    c.production.owner_id&&c.worker_ip&&c.bind_ip,'Check private routing, credentials and managed controller settings.');
  if(!fresh){
    const bootstrap=JSON.parse(readFileSync(seed));
    const identity=x=>[x.production.owner_id,x.production.virtual,x.production.management.target.ip,
      x.sandbox.management.target.ip,x.ingestion.sandbox_virtual,x.sandbox.target.ip,x.bind_ip,x.worker_ip,x.production.pair??null];
    assert(JSON.stringify(identity(c))===JSON.stringify(identity(bootstrap)),
      'Replay volume and bootstrap identities differ. Verify ownership and routing before restarting.');
    return;
  }
  const temp=dest+'.'+randomUUID();
  writeFileSync(temp,raw,{mode:0o600,flag:'wx',flush:true});
  try{linkSync(temp,dest)}finally{unlinkSync(temp)}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  initialize('/var/lib/insight','/seed/live.config.json');
