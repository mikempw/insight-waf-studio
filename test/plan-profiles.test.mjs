import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {profileBatch} from './wizard-profile-qualification.mjs';

const helper=readFileSync(new URL('../lib/plan-profiles.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const rows=compileProposal(profileBatch);
const profileRows=rows.filter(r=>r.key.startsWith('ltm profile '));
const keys=rows.map(r=>r.key).join('|');
const refs=rows.at(-1).profile;
const stock=`ltm profile client-ssl Common/clientssl {
    cert Common/default.crt
    defaults-from none
    renegotiation enabled
    key Common/default.key
}
ltm profile server-ssl Common/serverssl {
    defaults-from none
    renegotiation enabled
}
ltm profile client-ssl Common/unrelated {
    defaults-from Common/clientssl
    cert-key-chain {
        default {
            key Common/private.key
            passphrase protected-data
        }
    }
}
`;
const cert=`ltm profile client-ssl Common/studio_trial_cert {
    cert-key-chain {
        default {
            cert Common/default.crt
            key Common/default.key
        }
    }
    defaults-from Common/clientssl
    inherit-certkeychain false
}
`;
const client=`ltm profile client-ssl Common/studio_trial_client {
    defaults-from Common/clientssl
}
`;
const post=stock+cert+client+`ltm profile server-ssl /Common/studio_trial_server {
    defaults-from /Common/serverssl
}
`;

// Shell runs only in the guest. Exercise it with a fixed fake tmsh executable.
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const shell={skip:!existsSync(bash)&&'Requires Bash'};
function inventory(raw,options={},success=true){
 const script=helper+'\n'+`
 tmsh(){
  [[ "$*" = '-q -c cd /; list ltm profile client-ssl recursive; list ltm profile server-ssl recursive' ]] || return 90
  echo protected-data >&2
  printf '%s' "$raw"
  return "$status"
 }
 scoped_profiles`;
 const r=spawnSync(bash,['--noprofile','--norc','-s'],{input:script+'\n',encoding:'utf8',windowsHide:true,timeout:15000,
  env:{...(process.platform==='win32'?process.env:{PATH:'/usr/bin:/bin'}),keys,profile_refs:refs,raw,status:'0',action:'inspect',pending:'no',...options}});
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 assert.equal(r.status===0,success);
 assert.doesNotMatch(r.stdout,/protected-data|passphrase|private.key|unrelated/);
 if(!success)assert.equal(r.stdout,'');
 return r.stdout;
}
test('pre-image omits stock and unrelated profiles, retaining existing typed listener dependencies',shell,()=>{
 for(const action of ['inspect','review','deploy'])assert.equal(inventory(stock,{action}),'');
 const dependency=inventory(stock+client,{keys:'ltm virtual /Common/studio_trial_tls'});
 readback([profileRows[0]],dependency);
 inventory(stock,{keys:'ltm virtual /Common/studio_trial_tls'},false);
 inventory(stock+client,{},false);
 inventory(stock,{profile_refs:'/Common/studio_trial_server'},false);
});
test('post-image and rollback project only validated profile metadata using the same identities',shell,()=>{
 const projected=inventory(post,{action:'deploy',pending:'yes'});
 assert.equal(projected,inventory(post,{action:'rollback'}));
 assert.equal(projected.match(/^ltm profile /gm).length,3);
 readback(profileRows,projected);
 readback(profileRows,inventory(post.replace(cert,`ltm profile client-ssl /Common/studio_trial_cert {
    defaults-from /Common/clientssl
    cert /Common/default.crt
    key /Common/default.key
}
`),{action:'rollback'}));
});
test('mismatched identities, missing output, unsupported fields and ambiguous credential references fail closed',shell,()=>{
 for(const invalid of [
  post+client,post+stock,post.replace(client,''),post.replace('Common/serverssl {','Common/other {'),
  post.replace('client-ssl Common/studio_trial_client','server-ssl Common/studio_trial_client'),
  post.replace('defaults-from /Common/serverssl','defaults-from /Common/other'),
  post.replace('key Common/default.key\n        }','key Common/private.key\n        }'),
  post.replace('key Common/default.key\n        }','passphrase protected-data\n        }'),
  post.replace('key Common/default.key\n        }','key Common/default.key\n            key Common/default.key\n        }'),
  post.replace('inherit-certkeychain false','unsupported protected-data'),
  post.slice(0,-2),'',post+'unexpected output\n'
 ])inventory(invalid,{action:'rollback'},false);
 inventory(post,{action:'rollback',status:'1'},false);
 inventory(stock,{keys:'ltm profile client-ssl /Common/clientssl'},false);
 inventory(stock,{profile_refs:'../other'},false);
});
test('explicit certificate references differ from the inherited chain emitted by TMOS',shell,()=>{
 const actual=cert.replace('    cert-key-chain {','    app-service none\n    cert Common/default.crt\n    cert-key-chain {')
  .replace('    inherit-certkeychain false','    inherit-ca-certkeychain true\n    inherit-certkeychain false\n    key Common/default.key');
 const inherited=cert.replace('studio_trial_cert','studio_trial_client')
  .replace('    inherit-certkeychain false','    inherit-ca-certkeychain true\n    inherit-certkeychain true');
 const raw=post.replace(cert,actual).replace(client,inherited);
 const projected=inventory(raw,{action:'rollback'});
 readback(profileRows,projected);
 assert.equal(projected.match(/^    cert /gm)?.length,1);
 assert.throws(()=>readback(profileRows,inventory(raw.replace('inherit-certkeychain false','inherit-certkeychain true'),{action:'rollback'})),/READBACK/);
 for(const wrong of ['false','true\n    inherit-ca-certkeychain true','invalid'])
  inventory(raw.replace('inherit-ca-certkeychain true','inherit-ca-certkeychain '+wrong),{action:'rollback'},false);
});
test('strict Rust and WASM agree after projecting transport profile defaults out of the wizard inventory',
 {skip:shell.skip||!existsSync(nativePath)},async()=>{
 const baseline='ltm node Common/qa_backend_a { address 198.18.78.4 }\n'+
  'ltm pool Common/qa_origin { members { Common/qa_backend_a:pcsync-https { address 198.18.78.4 } } monitor Common/http }\n';
 const builtins=stock.slice(0,stock.indexOf('ltm profile client-ssl Common/unrelated'));
 // Reproduce the old full-inventory finding without changing the TLS rule.
 await assert.rejects(qualifyTransaction(baseline+builtins,profileBatch),/RUST_RENEGOTIATION_SCOPE/);
 const projected=inventory(stock);
 const q=await qualifyTransaction(baseline+projected,profileBatch);
 assert.equal(inverseLines(rows,q.undo).length,4);
 assert.equal(q.undo.split('\n')[0],'delete ltm virtual /Common/studio_trial_tls');
 const listener=rows.at(-1),scope={keys:listener.key};
 const dependency=inventory(stock+client,scope);
 const listenerOnly=await qualifyTransaction(baseline+dependency,listener.command);
 assert.equal(listenerOnly.undo,'delete ltm virtual /Common/studio_trial_tls');
 const builtin=listener.command.replace(refs,'/Common/clientssl');
 assert.equal((await qualifyTransaction(baseline+inventory(stock,{...scope,profile_refs:''}),builtin)).undo,listenerOnly.undo);
 // A related custom profile carrying unknown settings must still be held.
 inventory(stock+client.replace('defaults-from','renegotiation enabled\n    defaults-from'),scope,false);
});
