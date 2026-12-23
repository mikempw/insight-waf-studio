import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {cases,parseCorpus} from './ve-corpus.mjs';
import {buildDns} from './rc29-dns.mjs';
import {dnsStages,dnsUndo,appendDns} from './rc29-dns-lab.mjs';
import {dualTls} from './rc29-network.mjs';
import {recoveryTable} from './rc29-rehearsal.mjs';
import {labRecovery} from './rc29-asm-lab.mjs';

const sets=buildDns(cases,s=>createHash('sha256').update(s).digest('hex'));
const negatives={
 dns:{2:['01070233',3,'WIDEIP_POOL_REFERENCE'],4:[null,null,'GTM_LISTENER_FORMAT']},
 'dns-ltm':{1:['01020036',0,'DNS_PARENT'],2:['01020036',3,'UNRESOLVED'],4:['01020036',5,'UNRESOLVED']},
 waf:{0:[null,1,'ASM_INACTIVE_FLAG'],4:['010716d9',5,'ASM_WEBSECURITY']},
 'waf-dns':{}
};
for(const [scope,{rows}] of Object.entries(sets)){
 test(scope+' recorded native outcomes and offline boundaries',async()=>{
   const data=JSON.parse(readFileSync('test/rc29-'+scope+'.json','utf8'));
   const lines=data.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
   assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),scope),data);
   assert.deepEqual(data.provisioned,['asm','gtm','ltm']);
   const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
   runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
   for(const {index,text} of rows){
     const row=data.rows[index];
     const negative=negatives[scope][index];
     if(negative){
       const [code,repair]=negative;
       assert.equal(row.status,code?'MCPD_REJECTED':'SYNTAX_REJECTED');
       assert.deepEqual(row.codes,code?[code]:[]);
       if(repair!==null)assert.equal(data.rows[repair].status,'ACCEPTED');
     }else assert.equal(row.status,'ACCEPTED');
     await c.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',
       network:'',change:text,target:data.version}});
     const r=c.result;
     if(negative?.[2])assert.ok(r.findings.some(x=>x.code===negative[2]),negative[2]);
     assert.notEqual(r.status,negative?'PASS':'FAIL',scope+' '+index);
     assert.equal(r.native_verified,false);
     if(negative)assert.equal(r.rollback_gate.verified,false);
   }
 });
}

test('GTM listener correction preserves address and port and uses validate-only',()=>{
 const record=JSON.parse(readFileSync('test/rc29-dns-transaction.json','utf8'));
 const file=sets.dns.rows[4].text.trim();
 const command='create '+file.replace(' { ',' ').replace(' }','');
 const transport=readFileSync('test/ve-protocol.mjs','utf8');
 assert.ok(transport.includes("interactive_check '"+command+"' || exit 85"));
 assert.equal(record.mode,'transaction-validate-only');
 assert.ok(record.unchanged&&record.discarded&&!record.proposalVerified);
});

test('DNS inverses precede network cleanup for every prefix of both fixed lab services',()=>{
 for(const base of [recoveryTable(dualTls),labRecovery()]){
   const table=appendDns(base);
   for(let i=1;i<=4;i++)assert.deepEqual(table[base.length-1+i],[...dnsUndo.slice(-i),...base.at(-1)]);
   assert.throws(()=>appendDns(base,dnsStages,[...dnsUndo].reverse()));
   assert.throws(()=>appendDns(base,dnsStages.slice(1)));
 }
});
