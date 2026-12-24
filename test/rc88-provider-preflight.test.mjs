import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,realpathSync,symlinkSync,unlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {verifyProviderRelease} from '../scripts/rc88-provider-preflight.mjs';

const root=fileURLToPath(new URL('..',import.meta.url));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const linux=process.platform==='linux';
const checkout=linux&&spawnSync('git',['rev-parse','--is-inside-work-tree'],{cwd:root}).status===0;

test('provider bundle is checked against the committed role sources before any installation',{skip:!checkout},t=>{
 const dir=realpathSync(mkdtempSync(join(tmpdir(),'rc88-provider-')));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const release=join(dir,'release');
 const stage=spawnSync('bash',['scripts/package-authority.sh',release],{cwd:root,timeout:30000});
 assert.equal(stage.status,0);
 const file=name=>join(release,name);
 const manifest=readFileSync(file('SHA256SUMS'),'utf8'),pin=sha(manifest);
 const revision=readFileSync(file('REVISION'),'utf8').trim();
 const proxy=spawnSync('git',['cat-file','blob',revision+':scripts/authority-proxy.mjs'],{cwd:root});
 assert.equal(proxy.status,0);
 assert.ok(!proxy.stdout.includes(13));
 const result=verifyProviderRelease(release,pin);
 assert.equal(result.status,'PACKAGE_MATCH_ONLY');
 assert.equal(result.revision,revision);
 assert.equal(result.proxySha256,sha(proxy.stdout));
 for(const key of ['installed','authorityVerified','reentryAuthorized','deploymentEnabled'])assert.equal(result[key],false);
 for(const value of Object.values(result.unitDefaults))
  assert.ok(['ABSENT','CHECK_INSTALLATION','PRESENT_UNVERIFIED'].includes(value));
 for(const bad of [undefined,'',pin+'\n',[pin],sha('other')])assert.throws(()=>verifyProviderRelease(release,bad));
 const alias=join(dir,'redirected');
 symlinkSync(release,alias);
 assert.throws(()=>verifyProviderRelease(alias,pin));
 writeFileSync(file('unexpected'),'unused');
 assert.throws(()=>verifyProviderRelease(release,pin));
 unlinkSync(file('unexpected'));
 const role=file('insight-authority-proxy.tar.gz');
 const prior=readFileSync(role),other=readFileSync(file('insight-provider.tar.gz'));
 writeFileSync(role,other);
 assert.throws(()=>verifyProviderRelease(release,pin));
 // Substituting a role with a matching new manifest still fails source comparison.
 const forged=manifest.replace(sha(prior),sha(other));
 writeFileSync(file('SHA256SUMS'),forged);
 assert.throws(()=>verifyProviderRelease(release,sha(forged)));
 unlinkSync(role);
 symlinkSync(file('insight-provider.tar.gz'),role);
 assert.throws(()=>verifyProviderRelease(release,sha(forged)));
});

test('package CLI fails closed without echoing untrusted paths or missing pins',()=>{
 const cli=spawnSync(process.execPath,['scripts/rc88-provider-preflight.mjs','private-placeholder'],
  {cwd:root,encoding:'utf8'});
 assert.equal(cli.status,2);
 assert.equal(cli.stderr,'');
 assert.deepEqual(JSON.parse(cli.stdout),{status:'PACKAGE_UNCONFIRMED',installed:false,
  authorityVerified:false,reentryAuthorized:false,deploymentEnabled:false});
});
