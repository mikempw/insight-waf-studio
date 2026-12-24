import {campaignRows} from './rc30-campaigns.mjs';
import {serviceDimensions,serviceDependencies} from './rc30-modes.mjs';
import {publish} from './rc30-report.mjs';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {readFileSync,mkdirSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import {parseCorpus,selectCases} from './ve-corpus.mjs';
import {historicalRows,audit,label} from './historical-audit.mjs';
import {groups} from './rc29-module-groups.mjs';
import {axes} from './rc30-virtual.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=text=>createHash('sha256').update(text).digest('hex');
export function validateRecord(record,scope){
 const transcript=record.rows.map(r=>[r.sha256??r.templateSha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(record,parseCorpus([...transcript,'UNCHANGED'].join('\n'),scope));
 assert.ok(record.rows.every(r=>r.status!=='INCONCLUSIVE'));
}

const identity=r=>[r.version,r.build,[...r.provisioned].sort().join(','),r.sha256??r.templateSha256].join('/');
// Replay only provisioned contexts recorded by the VE. Nominal is a synthetic
// enabled level, not a claim about the original resource allocation.
export function replayBase(id){
 const modules=id.split('/')[2].split(',');
 return 'sys global-settings { hostname lab.example.invalid }\n'+
  ['afm','gtm','lc','apm','asm','avr','cgnat','dos','fps','pem','urldb','swg','ltm'].filter(m=>modules.includes(m)).map(m=>'sys provision '+m+' { level nominal }\n').join('');
}
export async function refresh(db,onReview,onFixture){
 const worker=read('../test/recorded-rc88/offline-worker.js');
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(worker,ctx);
 const engine=hash(worker);
 const catalog=JSON.parse(read('rc30-topics.json'));
 const pins=JSON.parse(read('rc30-pins.json'));
 db.exec(`PRAGMA foreign_keys=ON;
 BEGIN IMMEDIATE;`);
 try{
 db.exec(`
 CREATE TABLE IF NOT EXISTS topics(path TEXT PRIMARY KEY, fields TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, sha TEXT, version TEXT, build TEXT, provisioned TEXT, template INTEGER);
 CREATE TABLE IF NOT EXISTS observations(batch TEXT, ordinal INTEGER, label TEXT, case_id TEXT REFERENCES cases, status TEXT, code TEXT, PRIMARY KEY(batch,ordinal));
 CREATE TABLE IF NOT EXISTS replay(engine TEXT,case_id TEXT REFERENCES cases, verdict TEXT, rollback INTEGER, findings TEXT, PRIMARY KEY(engine,case_id));
 CREATE TABLE IF NOT EXISTS remedies(batch TEXT, ordinal INTEGER, control TEXT REFERENCES cases, reason TEXT, kind TEXT, evidence TEXT, PRIMARY KEY(batch,ordinal), FOREIGN KEY(batch,ordinal) REFERENCES observations);
 CREATE TABLE IF NOT EXISTS dimensions(case_id TEXT REFERENCES cases, field TEXT, value TEXT, PRIMARY KEY(case_id,field));
 CREATE TABLE IF NOT EXISTS dependencies(case_id TEXT REFERENCES cases, object TEXT, requires TEXT, PRIMARY KEY(case_id,object,requires));
 CREATE TABLE IF NOT EXISTS imports(batch TEXT PRIMARY KEY,digest TEXT);
 `);
 const run=(sql,...args)=>db.prepare(sql).run(...args);
 const checkPin=batch=>{
   const digest=hash(read(batch+'.json'));
   assert.equal(digest,pins[batch],batch);
   run('INSERT OR IGNORE INTO imports VALUES (?,?)',batch,digest);
   assert.equal(db.prepare('SELECT digest FROM imports WHERE batch=?').get(batch).digest,digest);
 };
 for(const name of ['rc30-topics','rc29-dns-transaction','rc29-afm','rc29-ilx-lifecycle'])checkPin(name);
 for(const [path,fields] of Object.entries(catalog.topics))run('INSERT OR IGNORE INTO topics VALUES (?,?)',path,JSON.stringify(fields));
 for(const [field,values] of Object.entries(axes))assert.deepEqual(values,catalog.topics['ltm virtual'][field]);
 const record=JSON.parse(read('rc30-https.json'));
 validateRecord(record,'virtual-https');
 const matrix=selectCases('virtual-https');
 const digests=JSON.parse(read('rc29-provisioned.json'));
 const controls=Object.values(groups).flatMap(({levels,inputs})=>Object.entries(inputs).map(([module,input])=>{
   const text=input+'\n';
   assert.equal(hash(text),digests[module]);
   return {module,text,version:'17.5.1.6',build:'0.0.25',suite:'rc29-provisioned',provisioned:levels,
     status:'ACCEPTED',sha256:digests[module],codes:[]};
 }));
 const checks=JSON.parse(read('rc30-options.json'));
 validateRecord(checks,'virtual-options');
 const bounds=selectCases('virtual-options');
 const options=checks.rows.map((r,i)=>({...r,text:bounds[i].text,suite:'rc30-options',
   version:checks.version,build:checks.build,provisioned:checks.provisioned}));
 const replayed=new Set();
 const modes=JSON.parse(read('rc30-modes.json'));
 validateRecord(modes,'virtual-modes');
 const inputs=selectCases('virtual-modes');
 const serviceRows=modes.rows.map((r,i)=>({...r,text:inputs[i].text,suite:'rc30-modes',
   version:modes.version,build:modes.build,provisioned:modes.provisioned}));
 const fixed=JSON.parse(read('rc30-fixes.json'));
 validateRecord(fixed,'virtual-fixes');
 const corrections=selectCases('virtual-fixes');
 const fixes=fixed.rows.map((r,i)=>({...r,text:corrections[i].text,suite:'rc30-fixes',
   version:fixed.version,build:fixed.build,provisioned:fixed.provisioned}));
 const campaign=campaignRows(validateRecord);
 // RC41 retests add one observation per captured input, even when several
 // rejections refer to the same corrected payload.
 const retests=['rc41-primary','rc41-mixed','rc41-link'].flatMap(suite=>{
   if(!Object.hasOwn(pins,suite)){
     assert.ok(!db.prepare('SELECT 1 FROM observations WHERE batch=?').get(suite),'Unpinned cached retest '+suite);
     return [];
   }
   const data=JSON.parse(read(suite+'.json'));
   validateRecord(data,suite);
   const fixtures=selectCases(suite);
   return data.rows.map((row,i)=>{
     assert.equal(row.status,'ACCEPTED',suite+' #'+i+' requires separate remediation');
     return {...row,text:fixtures[i].text,suite,version:data.version,build:data.build,provisioned:data.provisioned};
   });
 });
 const captures=[...retests,...campaign.rows,...serviceRows,...fixes,...historicalRows,...controls,...options,...record.rows.map((row,i)=>({...row,suite:'rc30-https',text:matrix[i].text,
   version:record.version,build:record.build,provisioned:record.provisioned}))];
 const verified=new Map();
 for(const [batch,rows] of Object.entries(Object.groupBy(captures,r=>r.suite))){
   checkPin(batch);
   for(const [i,row] of rows.entries()){
     const {version,build,text}=row;
     const k=identity(row);
     const sha256=row.sha256??row.templateSha256;
     if(text)assert.equal(hash(text),sha256);
     if(text)onFixture?.(k,text);
     run('INSERT OR IGNORE INTO cases VALUES (?,?,?,?,?,?)',k,sha256,version,build,row.provisioned.join(','),Number(!!row.templateSha256));
     const observation=[row.module,k,row.status,row.codes.join(',')];
     run('INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?)',batch,i,...observation);
     const stored=db.prepare('SELECT label,case_id,status,code FROM observations WHERE batch=? AND ordinal=?').get(batch,i);
     assert.deepEqual(Object.values(stored),observation,'Stored observation changed');
     if(row.status==='ACCEPTED'&&!verified.has(k))verified.set(k,batch+' #'+i);
     if(batch==='rc30-modes'){
       const values=row.module.split('/').slice(1);
       serviceDimensions.forEach((field,j)=>run('INSERT OR IGNORE INTO dimensions VALUES (?,?,?)',k,field,values[j]));
       for(const [object,requires] of serviceDependencies(row.module))
         run('INSERT OR IGNORE INTO dependencies VALUES (?,?,?)',k,object,requires);
     }
     if(batch==='rc30-https'){
       const values=row.module.split('/').slice(2);
       Object.keys(axes).forEach((field,j)=>run('INSERT OR IGNORE INTO dimensions VALUES (?,?,?)',k,field,values[j]));
       for(const [object,requires] of [['qa_service','qa_pool'],['qa_pool','qa_a'],['qa_pool','qa_b'],['qa_pool','https'],...['tcp','http','clientssl','serverssl','cookie'].map(p=>['qa_service',p])])
         run('INSERT OR IGNORE INTO dependencies VALUES (?,?,?)',k,object,requires);
     }
     if(!text){
       assert.equal(row.status,'INCONCLUSIVE');
       continue;
     }
     if(replayed.has(k))continue;
     replayed.add(k);
     ctx.result=null;
     await ctx.onmessage({data:{mode:1,strict:true,base:replayBase(k),network:'',change:text,target:version}});
     const r=ctx.result;
     assert.equal(r.native_verified,false);
     if(row.status==='ACCEPTED'&&r.status==='REVIEW')onReview?.(k,r.findings,r.coverage,text);
     const rollback=r.rollback_gate?.verified===true&&r.generated_rollback?.matches_baseline===true;
     run('INSERT OR REPLACE INTO replay VALUES (?,?,?,?,?)',engine,k,r.status,Number(rollback),JSON.stringify([...new Set(r.findings.map(f=>f.code))]));
   }
 }
 db.exec(`CREATE TABLE IF NOT EXISTS alternatives(batch TEXT, ordinal INTEGER, control TEXT REFERENCES cases, evidence TEXT,
   PRIMARY KEY(batch,ordinal), FOREIGN KEY(batch,ordinal) REFERENCES remedies)`);
 // Refresh derived links on existing databases as well as fresh imports.
 const link=(...values)=>run(`INSERT INTO remedies VALUES (?,?,?,?,?,?) ON CONFLICT(batch,ordinal)
   DO UPDATE SET control=excluded.control,reason=excluded.reason,kind=excluded.kind,evidence=excluded.evidence`,...values);
 for(const {suite,i,target,reason,evidence} of campaign.links){
   link(suite,i,identity(target),reason,target.status,evidence);
 }
 for(const [i,bad] of serviceRows.entries()){
   if(bad.status==='ACCEPTED')continue;
   assert.equal(bad.status,'MCPD_REJECTED');
   assert.deepEqual(bad.codes,['01070650']);
   const proxy=fixes.find(c=>c.module===bad.module.replace('/fasthttp/','/http/'));
   const fast=fixes.find(c=>c.module===bad.module.replace('/source_addr/','/none/'));
   assert.equal(proxy.status,'ACCEPTED');
   assert.equal(fast.status,'ACCEPTED');
   assert.equal(proxy.text,bad.text.replace('/Common/fasthttp { }','/Common/tcp { } /Common/http { }'));
   assert.equal(fast.text,bad.text.replace('persist { /Common/source_addr { default yes } } ',''));
   const evidence=c=>c.suite+' #'+fixes.indexOf(c);
   link(bad.suite,i,identity(proxy),
     'Keep persistence with TCP and HTTP, or retain FastHTTP without persistence.',proxy.status,evidence(proxy));
   run(`INSERT INTO alternatives VALUES (?,?,?,?) ON CONFLICT(batch,ordinal)
     DO UPDATE SET control=excluded.control,evidence=excluded.evidence`,bad.suite,i,identity(fast),evidence(fast));
 }
 for(let i=0;i<options.length;i+=2){
   const bad=options[i],good=options[i+1];
   assert.equal(bad.status,'SYNTAX_REJECTED');
   assert.equal(good.status,'ACCEPTED');
   const [,key,value]=good.module.split('/');
   assert.equal(bad.text.replace(key+' invalid ',key+' '+value+' '),good.text);
   link(bad.suite,i,identity(good),'Set '+key+' to '+value+'.',good.status,label(good));
 }
 for(const {source,target,reason} of audit){
   const batch=source.suite;
   const i=historicalRows.filter(r=>r.suite===batch).indexOf(source);
   let k=target?.status==='ACCEPTED'?identity(target):null;
   let evidence=target?label(target):null;
   if(k){
     assert.ok(verified.has(k),'Unverified historical control '+batch+' #'+i);
     // Keep the audited payload fixed. Prefer an actual acceptance on the
     // original version, build and provisioning, never a guessed label.
     const exact=identity({...target,version:source.version,build:source.build,provisioned:source.provisioned});
     if(exact!==k&&verified.has(exact)){
       k=exact;
       evidence=verified.get(k);
     }
   }
   link(batch,i,k,reason,target?.status??'BLOCKED',evidence);
 }
 const all=(sql,...args)=>db.prepare(sql).all(...args);
 const summary=all(`SELECT o.status,r.verdict,r.rollback,count(DISTINCT o.case_id) AS cases FROM observations o LEFT JOIN replay r ON o.case_id=r.case_id AND r.engine=? GROUP BY 1,2,3 ORDER BY 1,2,3`,engine);
 const count=t=>db.prepare('SELECT count(*) n FROM '+t).get().n;
 const unsafe=all(`SELECT o.batch,o.ordinal FROM observations o LEFT JOIN replay r ON r.case_id=o.case_id AND r.engine=?
 WHERE (o.status!='INCONCLUSIVE' AND r.verdict IS NULL)
 OR (o.status!='ACCEPTED' AND r.verdict='PASS') OR (o.status='ACCEPTED' AND r.verdict='FAIL')
 OR (r.verdict='PASS' AND r.rollback!=1)`,engine);
 assert.deepEqual(unsafe,[],'Offline safety regression');
 const report={topics:count('topics'),cases:count('cases'),observations:count('observations'),remedies:count('remedies'),engine,summary};
 db.exec('COMMIT');
 return report;
 }catch(e){db.exec('ROLLBACK');throw e}
}
if(import.meta.main){
 mkdirSync('runtime',{recursive:true});
 const db=new DatabaseSync('runtime/rc30.sqlite');
 try{const report=await refresh(db);publish(db,report);console.log(JSON.stringify(report,null,2))}finally{db.close()}
}
