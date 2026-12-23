// Run with an unpacked, trusted RC.10, RC.11, RC.12, RC.12.1, RC.13, RC.13.1 or RC.14 tree. No environment settings or real volumes are inherited.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {cpSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {resolve} from 'node:path';
import {defaults} from '../public/policy.mjs';

const prior=resolve(process.argv[2]||'.');
assert.match(readFileSync(prior+'/README.md','utf8').split('\n')[0],/1\.0\.0-rc\.1(?:[014]|[23](?:\.1)?)$/);
const root=mkdtempSync(tmpdir()+'/studio-upgrade-'),token=randomBytes(32).toString('hex');
const data=root+'/data',backup=root+'/backup';
async function run(cwd,volume,test){
  const probe=createServer().listen(0,'127.0.0.1');
  await once(probe,'listening');
  const port=String(probe.address().port);await new Promise(done=>probe.close(done));
  const base='http://127.0.0.1:'+port;
  const child=spawn(process.execPath,['server.mjs'],{cwd,env:{STUDIO_DATA:volume,BIND:'127.0.0.1',PORT:port,
    TOKEN_FILE:root+'/operator'},stdio:['ignore','pipe','inherit']});
  const exited=once(child,'exit');
  try{
    await Promise.race([once(child.stdout,'data'),exited.then(()=>{throw Error('Studio failed to start')})]);
    let session;
    async function api(op,body={}){
      const res=await fetch(base+'/api/'+op,{method:'POST',headers:{Origin:base,'Content-Type':'application/json',
        ...(session?{'X-Studio-Session':session}:{Authorization:'Bearer '+token})},body:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
      const r=await res.json();assert.equal(res.status,200,r.error||op);return r;
    }
    session=(await api('session')).session;
    await test(api);
  }finally{child.kill();await exited}
}

try{
  writeFileSync(root+'/operator',token,{mode:0o600});
  let hash,scan,head;
  const cve='CVE-2025-12345';
  await run(prior,data,async api=>{
    hash=(await api('save',{draft:{...defaults(),name:'upgrade-test'}})).hash;
    scan=(await api('cve/scan',{application:'orders',deployment:'blue',scanId:'first',scannedAt:'2025-01-01T00:00:00Z',
      findings:[{component:'demo',version:'1',status:'affected',cve}]})).evidence;
    head=(await api('audit/report')).head;
  });
  cpSync(data,backup,{recursive:true});
  async function verify(api){
    assert.equal((await api('state')).versions[0].hash,hash);
    const dashboard=await api('cve/status');
    assert.equal(dashboard.rows[0].evidence,scan);assert.equal(dashboard.rows[0].status,'open');
    const audit=await api('audit/report');
    assert(audit.head.sequence>head.sequence);
    assert(audit.items.some(event=>event.op==='cve/scan'&&event.evidence===scan));
    return dashboard;
  }
  await run('.',data,async api=>{
    const d=await verify(api);assert.deepEqual(d.mappings,[]);
    await api('cve/mappings',{previous:d.mappingDigest,version:1,mappings:[{cve,signatureId:1,
      source:'https://my.f5.com/manage/s/article/K123',reviewedAt:'2025-01-01'}]});
  });
  await run('.',data,async api=>assert.equal((await verify(api)).mappings[0].cve,cve));
  await run(prior,backup,async api=>assert.equal((await verify(api)).mappings?.length??0,0));
  console.log('Studio upgrade to RC.14.1, restart and previous backup restore passed on disposable local volumes.');
}finally{rmSync(root,{recursive:true,force:true})}
