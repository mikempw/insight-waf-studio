// Generate a local, script-free comparison from the pinned test inputs and recorded observations.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {serviceCases,variantCases,webCases} from './ltm-service.mjs';
import {repairs,repairCases} from './ltm-repairs.mjs';

const read=name=>JSON.parse(readFileSync(new URL('./ltm-'+name+'.json',import.meta.url))).rows;
const originals=[...serviceCases,...variantCases,...webCases];
const results=['verdicts','variants','web'].flatMap(read);
const accepted=read('corrected');
const escape=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
function panel(title,text,other){
 const lines=new Set(other.trimEnd().split('\n'));
 const code=text.trimEnd().split('\n').map(line=>lines.has(line)?escape(line):'<mark>'+escape(line)+'</mark>');
 return '<section><h3>'+escape(title)+'</h3><pre>'+code.join('\n\n')+'</pre></section>';
}
const cards=repairs.map(({id,original,corrected,reason})=>{
 const before=originals.find(x=>x.sha256===original&&x.module===id);
 const result=results.find(x=>x.sha256===original&&x.module===id);
 const after=repairCases.find(x=>x.sha256===corrected);
 assert.equal(accepted.find(x=>x.sha256===corrected)?.status,'ACCEPTED');
 const label=[result.status,...result.codes].join(' ');
 return '<details><summary>'+escape(id)+'</summary><p>'+escape(reason)+'</p><article>'+
   panel('Original · '+label,before.text,after.text)+panel('Correction · ACCEPTED',after.text,before.text)+
   '</article></details>';
});
const html=`<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>LTM service corrections</title>
<style>body{max-width:1400px;margin:3% auto;padding:0 2%;font:16px/1.5 system-ui;color:#15324b}
details{border-top:1px solid #ccd9df;padding:12px}summary{cursor:pointer;font-weight:600}
article{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,400px),1fr));gap:18px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f8fa;padding:16px;font:14px/1.5 monospace}
mark{background:#ffebc4}section+section mark{background:#c4f3e2}h3{font-size:15px}</style>
<h1>LTM service corrections</h1>
<p>TMOS 17.5.1.6 · Build 0.0.25 · ${cards.length} comparisons · ${accepted.length} distinct corrections</p>
<p>Expand a case to compare synthetic inputs. Highlights show changed lines. Acceptance covers native merge validation only. No configuration was applied.</p>
${cards.join('\n')}</html>`;
writeFileSync('ltm-comparison.html',html,{flag:'wx'});
