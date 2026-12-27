// Synthetic inventory only. No device or transport is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {compileProposal} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {interfaceBatch} from './wizard-network-qualification.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const helper=readFileSync(new URL('../lib/plan-interface.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const rows=compileProposal(interfaceBatch),name=rows[0].object,port=rows[0].value;
const ref=name+','+port,keys='net vlan '+name+'|net fdb vlan '+name;
const compact='        1.1 { }';
const full='        1.1 {\n            untagged\n        }';
const first=`net vlan Common/studio_trial_interface {
    dag-adjustment none
    fwd-mode l3
    if-index 301
    interfaces {
${compact}
    }
    tag 4094
}
`;
const other=first.replace('Common/studio_trial_interface','/Tenant/front').replace('1.1 { }','1.2 { }').replace('4094','4093');
const listing=other+first;
const proof=first.replace(compact,full.replace('            untagged','            app-service none\n            tag-mode none\n            untagged'));
const second=proof.replace('Common/studio_trial_interface','/Tenant/front').replace('1.1 {','1.2 {').replace('4094','4093');
const projected=other+first.replace(compact,full);
function run(overrides={}){
 const r=spawnSync(bash,['--noprofile','--norc','-s'],{encoding:'utf8',windowsHide:true,timeout:15000,
  env:{...process.env,keys,interface_refs:ref,listing,proof,second,action:'deploy',pending:'yes',proof_rc:'0',list_rc:'0',...overrides},
  input:helper+'\n'+String.raw`
tmsh(){
 [[ $# = 3 && $1 = -q && $2 = -c ]] || return 2
 case "$3" in
  'cd /; list net vlan recursive') printf '%s' "$listing";return "$list_rc";;
  'cd /; list net vlan /Common/studio_trial_interface all-properties') printf '%s' "$proof";;
  'cd /; list net vlan /Tenant/front all-properties') printf '%s' "$second";;
  *) return 3;;
 esac
 return "$proof_rc"
}
scoped_vlans
`});
 assert.ifError(r.error);
 return r;
}

test('only an explicitly verified untagged member is expanded for deployment and rollback',{skip},()=>{
 assert.throws(()=>readback(rows,listing),/READBACK_VALUE/);
 for(const opts of [{},{action:'rollback',pending:'no'},{listing:projected},{proof:proof.replace('Common/','/Common/')}]){
   const result=run(opts);
   assert.equal(result.status,0,result.stderr);
   assert.equal(result.stdout,projected);
   readback(rows,result.stdout);
 }
 for(const suffix of ['','\n\n']){
   assert.equal(run({listing:listing.trimEnd()+suffix}).stdout,projected.trimEnd()+suffix);
 }
});
test('pre-create and unrelated inventories stay byte-for-byte unchanged without a proof query',{skip},()=>{
 for(const opts of [{action:'inspect'},{action:'review'},{pending:'no'},{interface_refs:''}]){
   const result=run({...opts,proof_rc:'1'});
   assert.equal(result.status,0);
   assert.equal(result.stdout,listing);
 }
});
test('only the named interfaces in a multi-VLAN request can gain untagged status',{skip},()=>{
 const opts={interface_refs:ref+'|/Tenant/front,1.2',keys:keys+'|net vlan /Tenant/front'};
 const result=run(opts);
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stdout,projected.replace('        1.2 { }',full.replace('1.1','1.2')));
 for(const bad of [{second:''},{second:proof},{interface_refs:ref+'|/Tenant/front,1.1'}]){
   const r=run({...opts,...bad});
   assert.equal(r.status,1);assert.equal(r.stdout,'');
 }
});
test('partial, ambiguous, stale, tagged and out-of-scope evidence fails without emitting inventory',{skip},()=>{
 for(const bad of [
   {proof_rc:'1'},{list_rc:'1'},{proof:''},{proof:proof+proof},{proof:second},
   {proof:proof.replace('1.1 {','1.10 {')},{proof:proof.replace('tag-mode none','tag-mode customer')},
   {proof:proof.replace('app-service none','app-service other')},{proof:proof.replace('            app-service none\n','')},
   {proof:proof.replace('            tag-mode none\n','')},{proof:proof.replace('untagged','tagged')},
   {proof:proof.replace('untagged','untagged\n            untagged')},
   {proof:proof.replace('tag-mode none','tag-mode none\n            tag-mode none')},
   {proof:proof.replace('        }','        }\n        1.2 { }')},{proof:proof.slice(0,-2)},
   {listing:other},{listing:listing+first},{listing:listing.replace(compact,'        1.10 { }')},
   {listing:listing.replace(compact,compact+'\n        1.2 { }')},
   {listing:listing.replace(compact,full.replace('untagged','tagged'))},{listing:listing.slice(0,-2)},
   {keys:'net fdb vlan '+name},{keys:'net vlan '+name+'1'},{interface_refs:ref+'|'+ref},
   {interface_refs:ref+'|'},{interface_refs:name+',0.1'},{interface_refs:ref+';list'},{interface_refs:ref+'\nother'}
 ]){
   const result=run(bad);
   assert.equal(result.status,1,JSON.stringify(bad));
   assert.equal(result.stdout,'');
 }
});
