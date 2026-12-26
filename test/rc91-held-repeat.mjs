import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {lstatSync} from 'node:fs';
import {pairedTransport} from './rc88-singletons.mjs';
import {prepareFull,selectCases,recheckHeld} from './ve-corpus.mjs';
import positions from './rc91-held-positions.json' with {type:'json'};

const hash=x=>createHash('sha256').update(x).digest('hex');
const inputs='c09d2e38df411715d3ca0f146b69e4a2972b14e037d5f752ed8ca6d741d22b6e';
const order='375f54e7a4540c5624fd4e186a9845246b5297832e59d319c3ff9d940170e57f';
const profiles=['asm','apm'];
const code=new Map([['ACCEPTED','A'],['MONITOR_WARNING','M'],['APM_LOG_WARNING','L']]);
// The same corrected file can repair multiple warnings. Preserve each
// original's position and require a fresh response for every link.
const fixes=[['2',[161,161]],['4',[0]],['5',[59,60,61]],['followup',[108]],['remedies',[44]],
 ['accessprobe',[0,20,40]],['probes',[0,0,32,32,36,36,68,68,72,72,104,104]],['cadence',[20,42,64]]];
function plan(mode){
 if(mode==='postheld')return {positions,order,inputs,count:1999,distinct:1999};
 assert.equal(mode,'postfixes');
 return {positions:fixes,count:26,distinct:19,
  inputs:'06bc5d23b91bb00bceb9d15b5f0e3da80ddee2b62aa5ac0b94fe521e94889111',
  order:'5d702316285743f5e322b7e0efdd7f8d35c6e92f67041396e0766fb0143d7188'};
}
export async function heldPlan(mode='postheld'){
 const {positions,order,inputs,count,distinct}=plan(mode);
 assert.equal(hash(JSON.stringify(positions)),order);
 await prepareFull();
 const hashes=[];
 for(const [part,indexes] of positions){
  const groups=profiles.map(profile=>selectCases('rc88-full-'+profile+'-'+part));
  for(const i of indexes){
   const {text,sha256}=groups[0][i];
   assert.ok(!/['\r\0]/.test(text)&&hash(text)===sha256&&groups[1][i].text===text&&groups[1][i].sha256===sha256);
   hashes.push(sha256);
  }
 }
 assert.equal(hashes.length,count);
 assert.equal(new Set(hashes).size,distinct);
 assert.equal(hash(hashes.join('')),inputs);
 return hashes;
}
export function checkHeld(report,mode='postheld'){
 const {count,inputs,order}=plan(mode);
 const {streams}=report;
 assert.equal(streams.length,2);
 for(const stream of streams)assert.ok(typeof stream==='string'&&stream.length===count&&!/[^AML]/.test(stream));
 assert.deepEqual(report,{inputs,order,profiles:['asm,ltm','apm,ltm'],streams,mode:'verify-merge',rollbackVerified:false});
 return report;
}
export async function repeatHeld(pairs,mode='postheld'){
 const {positions,order,inputs}=plan(mode);
 await heldPlan(mode);
 assert.equal(pairs.length,2);
 const args=pairs.map((pair,i)=>{
  const fixed=pairedTransport(...pair);
  const s=lstatSync(fixed[1]);
  assert.ok(s.isSocket()&&s.uid===process.getuid()&&(s.mode&0o077)===0&&pair[1].modules===profiles[i]+',ltm');
  return fixed;
 });
 const streams=['',''];
 for(const [part,indexes] of positions){
  // End both foreground SSH commands before releasing the controller lock.
  const replies=await Promise.allSettled(pairs.map(async([,binding],i)=>{
   const key='rc88-full-'+profiles[i]+'-'+part;
   const response=await recheckHeld(args[i],key,binding,indexes);
   assert.equal(response.unchanged,true);
   assert.equal(response.provisioned.join(','),binding.modules);
   assert.equal(response.rows.length,indexes.length);
   return response.rows.map(row=>{
    assert.ok(row.exit===0&&code.has(row.status));
    return code.get(row.status);
   }).join('');
  }));
  for(const [i,r] of replies.entries()){
   if(r.status!=='fulfilled')throw Error('Incomplete held observation');
   streams[i]+=r.value;
  }
  console.error('Paired files checked',streams[0].length);
 }
 return checkHeld({inputs,order,profiles:['asm,ltm','apm,ltm'],streams,mode:'verify-merge',rollbackVerified:false},mode);
}
