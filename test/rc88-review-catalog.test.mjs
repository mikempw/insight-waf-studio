import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {generate} from '../scripts/rc88-review-catalog.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {fullLookup} from '../public/rc88-full-lookup.mjs';
import archive from '../public/rc88-mcpd-index.mjs';
import qualification from '../public/qualification-data.mjs';
import catalog from '../public/rc88-review-catalog-data.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const file=readFileSync(new URL('../public/rc88-review-catalog-data.mjs',import.meta.url),'utf8').replaceAll('\r\n','\n');

test('the review catalog is reproducible and matches every held input from the seven paired VE runs',async()=>{
 // generate validates the attended receipts and initializes the pinned corpus.
 assert.equal(hash(await generate()),hash(file));
 assert.ok(Object.isFrozen(catalog));
 assert.equal(catalog.length,887);
 const entries=new Map(catalog.map(r=>[r.modules+'/'+r.index,r]));
 assert.equal(entries.size,catalog.length);
 const totals={accepted:0,rejected:0,warning:0,matchingSource:0};
 for(let part=0;part<7;part++){
  const url=new URL('./rc88-full-live-'+part+'.json',import.meta.url);
  const live=JSON.parse(readFileSync(url,'utf8'));
  const fixtures=selectCases('rc88-full-asm-'+part);
  for(const [i,{modules}] of live.profiles.entries()){
   const baselineSha256=hash(modeledBaseline(modules));
   for(const [j,{index,text,sha256}] of fixtures.entries()){
    const key=modules+'/'+index;
    if(live.predictions[i][j]!=='REVIEW'){
     assert.equal(entries.has(key),false);
     continue;
    }
    const row=entries.get(key);
    assert.ok(row,key);
    entries.delete(key);
    assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.codes)&&Object.isFrozen(row.findings));
    const [,native,...codes]=live.reports[i][j];
    const lookup=fullLookup({modules,version:live.version,build:live.build,baselineSha256,proposalSha256:sha256});
    assert.equal(row.sha256,sha256);
    assert.equal(row.native,native);
    assert.deepEqual(row.codes,codes);
    assert.equal(row.template,text.includes('@EPHEMERAL@'));
    assert.deepEqual(row.findings,lookup.warnings);
    assert.equal(lookup.strict,'REVIEW');
    if(native==='ACCEPTED')totals.accepted++;
    else if(native.endsWith('_REJECTED'))totals.rejected++;
    else if(native.endsWith('_WARNING'))totals.warning++;
    else assert.fail('Unconfirmed outcome');
    const sources=archive.rows.filter(a=>a[3]===sha256);
    const match=sources.find(a=>a[2]===modules);
    if(match)totals.matchingSource++;
    const original=qualification.rows[(match||sources[0])[11]];
    const [,source,label]=original.sources[0];
    assert.deepEqual([row.source,row.label],[source,label]);
    if(row.text!==null)assert.equal(hash(row.text),sha256);
   }
  }
 }
 assert.equal(entries.size,0);
 assert.deepEqual(totals,{accepted:511,rejected:364,warning:12,matchingSource:203});
});

test('ship each approved synthetic declaration once and omit all directory bindings and key references',()=>{
 const redacted=catalog.filter(r=>r.text===null);
 assert.equal(redacted.length,8);
 assert.deepEqual(redacted.map(r=>r.index).sort((a,b)=>a-b),[2,2,1056,1056,1058,1058,1098,1098]);
 assert.equal(catalog.filter(r=>r.template).length,4);
 assert.ok(catalog.every(r=>!r.template||r.text===null));
 // The reviewed offline finding names carry no supplied directory data.
 const scanned=file.replaceAll('"LDAP_ADMIN_PASSWORD"','').replaceAll('"LDAP_POOL_SELECTION"','');
 assert.ok(!/passw|private|credential|-----BEGIN|\.key\b|\bkey\b|secret|ldap|@|admin-dn|\b192\.168\./i.test(scanned));
 const texts=new Set(catalog.map(r=>r.text).filter(Boolean));
 assert.equal(texts.size,454);
 const serialized=file.split('\n').filter(line=>/^\d+:\[/.test(line));
 assert.equal(serialized.length,458);
 const released=serialized.map(line=>JSON.parse(line.slice(line.indexOf(':')+1).replace(/,$/,''))[1]).filter(Boolean);
 assert.equal(released.length,texts.size);
 assert.ok(released.every(text=>texts.has(text)));
 assert.equal(new Set(released).size,texts.size);
});
