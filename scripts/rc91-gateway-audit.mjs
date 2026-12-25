// Inspect the modeled transactions and undo scripts. Never connect to a VE.
import {BlockList,isIP} from 'node:net';
import {vsixCases} from '../test/rc91-vsix-cases.mjs';
import {vsixcustomCases} from '../test/rc91-vsixcustom-cases.mjs';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {profiles,readObservation} from './rc91-matrix.mjs';
import {gatewaysCases} from '../test/rc91-gateways-cases.mjs';
import {gatewaycustomCases} from '../test/rc91-gatewaycustom-cases.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import matrix from '../public/rc91-matrix-data.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
// Independent of the Rust route parser and its generated dependency graph.
function connectedNetwork(address){
 const [host,prefix]=address.split('/');
 const family=isIP(host);
 assert.ok(family);
 const block=new BlockList();
 block.addSubnet(host,Number(prefix),'ipv'+family);
 return gateway=>isIP(gateway)===family&&block.check(gateway,'ipv'+family);
}

export async function gatewayAudit(native=false,ipv6=false){
 const source=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(sha(source),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
 runInNewContext(source,ctx);
 const version='17.5.1.6';
 let verified=0,structural=0,rejected=0,typed=0,omissions=0,early=0,gatewayOrder=0,comparisons=0,trafficBlocks=0;
 const services=ipv6?[['vsix',vsixCases()],['vsixcustom',vsixcustomCases()]]:
  [['gateways',gatewaysCases()],['gatewaycustom',gatewaycustomCases()]];
 for(const [part,rows] of services){
  const record=await readObservation(part);
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,text:change,module} of rows){
    async function inspect(rollback){
     ctx.result=null;
     await ctx.onmessage({data:{mode:rollback?9:1,base,change,strict:true,network:'',
      target:version+(rollback?'\n'+rollback:'')}});
     const tx=ctx.result;
     assert.ok(tx&&!tx.error&&!tx.applied&&!tx.native_verified,module);
     const hashes=tx.change_report.sha256;
     assert.equal(hashes.baseline,sha(base));
     assert.equal(hashes.proposal,sha(change));
     if(rollback)assert.equal(hashes.rollback,sha(rollback));
     if(native){
      const input=JSON.stringify({operation:'verify',mode:'merge',base,change,target:version,strict:true,rollback});
      const cli=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{input,env:{},encoding:'utf8',timeout:10000});
      if(cli.error)throw cli.error;
      assert.equal(cli.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status],module);
      assert.deepEqual(JSON.parse(cli.stdout),tx,module);
      comparisons++;
     }
     return tx;
    }
    const tx=await inspect();
    const ref=await recordedMerge(base,change,modules,version,tx);
    assert.ok(ref.match&&!ref.eligible,module);
    const [,outcome,...codes]=record.reports[p][index];
    assert.equal(ref.record.native,outcome);
    assert.deepEqual(ref.record.codes,codes);
    assert.equal(ref.record.strict,tx.status);
    if(outcome!=='ACCEPTED'){
     assert.ok(ref.blocked&&!tx.rollback_gate.verified,module);
     assert.deepEqual([tx.status,tx.forward_status,tx.change_report.decision],['FAIL','FAIL','BLOCK'],module);
     // Check the typed cause against the recorded VE ID, not merely a
     // blocked status caused by an unverified inverse. Prefix syntax
     // refusals did not produce MCPD IDs.
     const failure=tx.findings.find(f=>f.level==='FAIL'&&
      (['ROUTE_SCOPE','SOURCE_PREFIX','SHARED_TAG'].includes(f.code)||
       f.code==='UNRESOLVED'&&f.object.startsWith('net route ')));
     if(failure){
      typed++;
      assert.match(failure.scope,/^Modeled empty lab inventory only/);
      if(module.endsWith('-prefix')){
       assert.deepEqual([failure.code,outcome,codes],['ROUTE_SCOPE','SYNTAX_REJECTED',[]]);
      }else{
       assert.equal(outcome,'MCPD_REJECTED');
       assert.equal(codes.length,1);
       assert.ok(failure.message.includes('('+codes[0]+')'),module);
      }
     }
     rejected++;
     continue;
    }
    const pass=tx.status==='PASS';
    assert.equal(tx.rollback_gate.verified,pass,module);
    assert.equal(tx.status,pass?'PASS':'REVIEW',module);
    const script=pass?tx.generated_rollback.script.trimEnd():await structuralCandidate({base,change,modules,tx});
    assert.ok(script,module);
    const lines=script.split('\n');
    const restored=await inspect(script);
    assert.equal(restored.status,tx.status,module);
    assert.equal(restored.manual_rollback.matches_baseline,true,module);
    assert.equal(restored.rollback_gate.verified,pass,module);
    assert.deepEqual(restored.manual_rollback.residual_objects,[]);
    const hazard=/-(network|broadcast|subnet)$/.test(module)?'UNRESOLVED':
     /-omit-(front|back|both)$/.test(module)?'SELF_SERVICE_SCOPE':null;
    if(hazard){
     assert.ok(pass&&ref.blocked&&!ref.eligible,module);
     assert.equal(ref.comparison.reason,'RISK_BLOCK',module);
     for(const result of [tx,restored]){
      assert.equal(result.change_report.decision,'BLOCK',module);
      assert.ok(result.change_report.factors.some(f=>f.code===hazard&&f.points===80),module);
     }
     trafficBlocks++;
    }
    assert.deepEqual(lines.toSorted(),change.trimEnd().split('\n').map(l=>'delete '+l.split(' {')[0]).sort(),module);
    if(pass)verified++;else structural++;
    // Try removing each self IP immediately before its dependent
    // route, including narrower prefixes and single-host overrides.
    const usedSelf=new Set();
    const locals=Array.from(change.matchAll(/^(net self \S+) \{ address (\S+) /gm));
    assert.equal(locals.length,2,module);
    for(const [,name,gateway] of change.matchAll(/^(net route \S+) .* gw (\S+) \}/gm)){
     const owners=locals.filter(m=>connectedNetwork(m[2])(gateway));
     assert.equal(owners.length,1,module);
     const drop='delete '+owners[0][1],at=lines.indexOf('delete '+name);
     usedSelf.add(drop);
     assert.ok(at>=0&&lines.indexOf(drop)>at,module);
     const wrong=lines.filter(s=>s!==drop).toSpliced(at,0,drop);
     const tx=await inspect(wrong.join('\n'));
     assert.equal(tx.status,'FAIL',module);
     assert.equal(tx.manual_rollback.matches_baseline,false);
     assert.equal(tx.manual_rollback.steps[at].status,'FAILED');
     assert.equal(tx.rollback_gate.verified,false);
     assert.ok(tx.findings.some(f=>f.code==='ROUTE_DELETE_ORDER'&&f.line===at+1),module);
     gatewayOrder++;
    }
    for(const [j,line] of lines.entries()){
     const rest=lines.toSpliced(j,1);
     const missed=await inspect(rest.join('\n'));
     assert.equal(missed.status,'FAIL',module+' without '+line);
     assert.equal(missed.manual_rollback.matches_baseline,false);
     assert.ok(missed.manual_rollback.residual_objects.includes(line.slice(7)));
     assert.equal(missed.rollback_gate.verified,false);
     omissions++;
     // An unused VLAN has no dependent to protect. The back-client
     // control deliberately places both self IPs on the same VLAN.
     if(line.startsWith('delete net vlan ')&&change.split(line.slice('delete net vlan '.length)+' ').length<3)continue;
     if(!/^delete (?:net vlan|ltm (?:pool|node)) /.test(line)&&
        !(ipv6?usedSelf.has(line):line.endsWith('_back')&&/-(?:standard|specific|split|lower|upper|mixed|omit-(?:front|back|both))$/.test(module)))continue;
     const bad=await inspect([line,...rest].join('\n'));
     assert.equal(bad.status,'FAIL',module+' first '+line);
     assert.equal(bad.manual_rollback.matches_baseline,false,module);
     assert.equal(bad.manual_rollback.steps[0].status,'FAILED',module+' first '+line);
     assert.equal(bad.rollback_gate.verified,false);
     early++;
    }
   }
  }
 }
 assert.equal(typed,ipv6?108:60);
 return {verified,structural,rejected,trafficBlocks,omissions,early,gatewayOrder,comparisons,committedRecovery:false,trafficVerified:false};
}
if(import.meta.main)console.log(await gatewayAudit(process.argv.includes('--native'),process.argv.includes('--ipv6')));
