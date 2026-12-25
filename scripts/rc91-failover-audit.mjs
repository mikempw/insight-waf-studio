import assert from 'node:assert/strict';
import {compareForecasts} from './rc91-review-baseline.mjs';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {comparePart,readObservation,predict,profiles} from './rc91-matrix.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import {compareSites} from './rc91-failover-history.mjs';
const pins={
 failover:'ae1514fa7d591b0eddc264c94d7fecfb76d9c5d6fc3443c62135e1e6c77dfd6c',
 failmore:'49889e4db62a7f122cf3def9115d4f3b75529c892ed7735298e22d0d009d8d28'
};

// Monitor states are scenario inputs. Do not label a hypothetical candidate
// as a returned A record or a reachable HTTPS endpoint.
async function trace(inspect,base,text,part,id,stats,observation){
 const accepted=observation[1]==='ACCEPTED';
 const key=id.split('-').slice(2).join('-'),extra=part==='failmore';
 const paired=['standard','west-first','reverse-members','alternate-port','derived'].includes(key);
 const member=side=>'/Common/'+(extra?'site91_other_':'site91_')+side+'_host:'+(extra?'site91_other_':'site91_')+side+'_service';
 const name=extra?'site91.alt.example.invalid':'site91.example.invalid';
 const destination=extra?'203.0.113.105':'203.0.113.53';
 const scenarios=[
  ['available','available',key==='west-first'?'west':'east'],
  ['offline','available','west'],['available','offline','east'],
  ['offline','offline','NO_AVAILABLE'],['unknown','available','UNRESOLVED'],
  ['available',undefined,'UNRESOLVED']
 ];
 if(paired)assert.equal(accepted,true,id);
 for(const protocol of ['tcp','udp']){
  for(const [east,west,expected] of paired?scenarios:scenarios.slice(0,1)){
   const health={[member('east')]:east};
   if(west)health[member('west')]=west;
   const dns_query={name,health};
   const request={source:'192.0.2.55',destination,port:53,protocol,dns_query};
   const tx=await inspect(base,text,undefined,JSON.stringify(request));
   const label=[part,id,protocol,east,west].join(' ');
   if(tx.status==='FAIL'){
    const ids={DNS_SITE_MONITOR:'01070022',DNS_SITE_DATACENTER:'01070189',UNRESOLVED:'01020036',
     DNS_SITE_SERVER:'01070226',DNS_SITE_VIRTUAL:'01070226',WIDEIP_POOL_REFERENCE:'01070233'};
    const identified=tx.findings.filter(f=>f.level==='FAIL'&&f.scope?.startsWith('Modeled empty lab inventory only.'));
    if(observation[1]==='MCPD_REJECTED'){
     assert.equal(observation[0],1,label);
     assert.ok(observation[2]&&identified.some(f=>ids[f.code]===observation[2]),label);
    }else{
     assert.equal(observation[0],1,label);
     const reasons={SYNTAX_REJECTED:['DNS_SITE_ORDER_FIELD','DNS_SITE_DEVICE'],INPUT_REJECTED:['DNS_SITE_ORDER_RANGE']};
     assert.ok(identified.some(f=>reasons[observation[1]]?.includes(f.code)),label);
    }
    assert.equal(tx.rollback_gate.verified,false,label);
    assert.equal(tx.flow.after,null,label);
    assert.deepEqual(tx.flow.request.dns_query,dns_query,label);
    stats.blocked++;
    continue;
   }
   assert.ok(tx.flow.review&&!tx.rollback_gate.verified&&tx.status==='REVIEW',label);
   assert.deepEqual(tx.flow.request.dns_query,dns_query,label);
   const site=tx.flow.after.dns_site;
   assert.ok(site?.reason,label);
   for(const k of ['native_verified','response_verified','traffic_verified','health_verified'])assert.equal(site[k],false,label);
   const target=paired?expected:'UNRESOLVED';
   const selected=['east','west'].includes(target);
   assert.equal(site.status,selected?'CANDIDATE':target,label);
   if(selected){
    assert.equal(site.member,member(target),label);
    assert.equal(site.address,'198.51.100.'+((extra?121:111)+(target==='west'?1:0)),label);
    assert.equal(site.port,extra?9443:key==='alternate-port'?8443:443,label);
    stats.candidates++;
   }else{
    assert.deepEqual([site.member,site.address,site.port],[null,null,null],label);
    if(target==='NO_AVAILABLE')stats.down++;
    else stats.unresolved++;
   }
  }
 }
}
export async function auditFailover(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(Object.keys(pins),native);
 const results={history:await compareSites(native)};
 for(const plan of current.results){
  const {part}=plan;
  const raw=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(raw).digest('hex'),pins[part]);
  const record=await readObservation(part);
  const original=comparePart(JSON.parse(raw).results[0],record);
  const score=comparePart(plan,record);
  assert.deepEqual(record.reports[0],record.reports[1]);
  assert.deepEqual([score.unknown,score.disagreements,score.strictConflicts],[[],[],[]]);
  const result=results[part]={counts:score.counts,priorDisagreements:original.disagreements.length,
   priorUnknown:original.unknown.length,structural:0,omissions:0,premature:0,candidates:0,down:0,unresolved:0,blocked:0};
  if(part==='failmore'){
   const frozen=readFileSync('test/rc91-failmore-candidate.json','utf8').replaceAll('\r\n','\n');
   assert.equal(createHash('sha256').update(frozen).digest('hex'),'8f84527f56a3f59494847d0d9c20f632b689c1a30677cda767bbf8064ebc81a9');
   const candidate=JSON.parse(frozen);
   assert.deepEqual(candidate.profiles,profiles);
   const changed=compareForecasts(candidate.results[0],plan,record);
   assert.deepEqual(changed,[0,1].flatMap(side=>[5,6,7,8,9,15,16,17,18,19,25,26,27,28,29].map(i=>[i,side])));
   const blind=comparePart(candidate.results[0],record);
   result.blindUnknown=blind.unknown.length;
   result.blindDisagreements=blind.disagreements.length;
   assert.deepEqual(blind.strictConflicts,[]);
   const rows=selectCases('rc88-full-asm-'+part);
   result.corrections=0;
   for(const {index,module,text} of rows){
    const [group,,...words]=module.split('/')[1].split('-');
    const edit={
     legacy:['order 1','member-order 1'],
     'empty-prober':['addresses { }','addresses { 198.51.100.120 }'],
     'unknown-dc':['site91_other_absent','site91_other_east'],
     'bad-probe':['site91_other_absent','site91_other_tcp'],
     'missing-profile':['ltm virtual /Common/site91_other_listener_udp',
      'ltm profile dns /Common/site91_other_query { defaults-from /Common/dns }\nltm virtual /Common/site91_other_listener_udp']
    }[words.join('-')];
    if(!edit)continue;
    const variant=words.join('-')==='missing-profile'?'derived':'standard';
    const fixed=rows.find(r=>r.module==='failmore/'+group+'-failmore-'+variant);
    assert.equal(text.replaceAll(...edit),fixed.text,module);
    for(const side of record.reports){
     assert.notEqual(side[index][1],'ACCEPTED');
     assert.equal(side[fixed.index][1],'ACCEPTED');
     result.corrections++;
    }
   }

  }
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,module,text} of selectCases('rc88-full-asm-'+part)){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&ref.blocked&&!ref.eligible,module);
    assert.ok(tx.status!=='PASS'&&!tx.rollback_gate.verified,module);
    const [,status]=record.reports[p][index];
    assert.equal(ref.record.native,status,module);
    const undo=await structuralCandidate({base,change:text,modules,tx});
    await trace(inspect,base,text,part,module.split('/')[1],result,record.reports[p][index]);
    if(status!=='ACCEPTED'){
     assert.equal(undo,null,module);
     continue;
    }
    assert.ok(undo,module);
    const lines=undo.split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort());
    const restored=await inspect(base,text,undo);
    assert.equal(restored.manual_rollback.matches_baseline,true,module);
    assert.equal(restored.rollback_gate.verified,false,module);
    result.structural++;
    for(const [i,line] of lines.entries()){
     const remainder=lines.filter((_,j)=>i!==j);
     const partial=await inspect(base,text,remainder.join('\n'));
     assert.equal(partial.rollback_gate.verified,false,module);
     assert.notEqual(partial.manual_rollback.matches_baseline,true,module);
     result.omissions++;
     // An unreferenced west host in the repeated east case may be
     // removed first. Only try premature deletion of live dependencies.
     if(/^delete gtm (?:server .*_host|datacenter |pool a )/.test(line)
       && !(module.endsWith('-duplicate-member')&&line.endsWith('west_host'))){
      const early=await inspect(base,text,[line,...remainder].join('\n'));
      assert.equal(early.rollback_gate.verified,false,module);
      assert.equal(early.manual_rollback.matches_baseline,false,module);
      result.premature++;
     }
    }
   }
  }
 }
 return results;
}
if(import.meta.main)console.log(await auditFailover(process.argv.includes('--native')));
