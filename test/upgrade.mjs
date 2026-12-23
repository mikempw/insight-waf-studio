// Run against an unpacked trusted Studio release on disposable private data.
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
const metadata=dir=>JSON.parse(readFileSync(resolve(dir,'package.json'),'utf8'));
const from=metadata(prior),to=metadata('.');
assert.equal(from.name,to.name);
// Historical fixtures predate the current line of release candidates.
const priorRc=/^1\.0\.0-rc\.([1-9]\d*)$/.exec(from.version);
const candidate=/^1\.0\.0-rc\.([1-9]\d*)$/.exec(to.version);
assert.ok(/^1\.0\.0-rc\.1[0-4](?:\.1)?$/.test(from.version)||
  (priorRc&&candidate&&Number(priorRc[1])>=55&&Number(priorRc[1])<Number(candidate[1])),
  'Choose a supported earlier Studio release');
assert.notEqual(prior,resolve('.'));
const root=mkdtempSync(tmpdir()+'/studio-upgrade-'),token=randomBytes(32).toString('hex');
const data=root+'/data',backup=root+'/backup';
async function run(cwd,volume,test){
  const probe=createServer().listen(0,'127.0.0.1');
  await once(probe,'listening');
  const port=String(probe.address().port);await new Promise(done=>probe.close(done));
  const base='http://127.0.0.1:'+port;
  const child=spawn(process.execPath,['server.mjs'],{cwd,env:{STUDIO_DATA:volume,BIND:'127.0.0.1',PORT:port,
    TOKEN_FILE:root+'/operator',...(cwd==='.'?{AUDIT_ANCHOR_FILE:root+'/anchor.json'}:{})},stdio:['ignore','pipe','inherit']});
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
  writeFileSync(root+'/anchor.json',JSON.stringify(head),{mode:0o600});
  async function verify(api){
    const state=await api('state');
    assert.equal(state.versions[0].hash,hash);
    if(from.version.startsWith('1.0.0-rc.5')){
      assert.match(state.writeHold,/Device writes disabled/);
      assert.equal(state.allowCreate,false);
      assert.equal(state.allowUpdate,false);
    }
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
  console.log('Upgrade from',from.version,'to',to.version,'with restart and backup restore passed.');
}finally{rmSync(root,{recursive:true,force:true})}
