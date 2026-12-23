// Portable report. No command bodies, device identifiers or external resources.
import {writeFileSync} from 'node:fs';
const escape=v=>String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
export function render(db,report){
 const rows=db.prepare(`SELECT o.batch,o.ordinal,o.label,c.provisioned,o.status,o.code,r.verdict,r.rollback,
   r.findings,m.kind,m.evidence,a.evidence alternative,m.reason,c.sha
   FROM observations o JOIN cases c ON c.id=o.case_id LEFT JOIN remedies m USING(batch,ordinal) LEFT JOIN alternatives a USING(batch,ordinal)
   LEFT JOIN replay r ON r.case_id=c.id AND r.engine=? ORDER BY o.batch DESC,o.ordinal`).all(report.engine);
 const display={
   'rc32-ltm':'RC32 LTM',
   'rc33-dns':'RC33 DNS + LTM',
   'rc34-asm':'RC34 ASM + LTM',
   'rc35-afm':'RC35 AFM + LTM',
   'rc36-cross':'RC36 AFM + ASM + DNS + LTM',
   'rc38-apm':'RC38 APM + LTM',

   'rc30-ltm-services':'LTM',
   'rc30-dns-services':'DNS',
   'rc30-combined-services':'LTM + DNS',
   'rc30-asm-services':'ASM',
   'rc30-bound-services':'LTM + ASM',
   'rc30-afm-services':'AFM',
   'rc30-firewall-services':'AFM + LTM'
 };
 const batches=db.prepare(`SELECT o.batch,count(*) AS total,sum(o.status='ACCEPTED') AS accepted,
   sum(o.status LIKE '%REJECTED') AS rejected,sum(m.control IS NOT NULL) AS corrected,
   sum(r.verdict='PASS' AND r.rollback=1) AS restored,sum(r.verdict='REVIEW') AS review
   FROM observations o LEFT JOIN remedies m USING(batch,ordinal)
   LEFT JOIN replay r ON r.case_id=o.case_id AND r.engine=?
   WHERE o.batch LIKE 'rc30-%-services' OR o.batch IN ('rc32-ltm', 'rc33-dns', 'rc34-asm', 'rc35-afm', 'rc36-cross', 'rc38-apm') GROUP BY o.batch ORDER BY o.batch`).all(report.engine);
 const fields=db.prepare('SELECT path,fields FROM topics ORDER BY path').all();
 const dimensions=batch=>db.prepare(`SELECT field,group_concat(DISTINCT value) choices
   FROM dimensions JOIN observations USING(case_id) WHERE batch=? GROUP BY field`).all(batch);
 const axes=dimensions('rc30-https');
 const modes=dimensions('rc30-modes');
 const byMode=db.prepare(`SELECT d.value AS mode,count(*) proposals,
   sum(o.status='ACCEPTED') accepted,sum(r.verdict='PASS' AND r.rollback=1) restored
   FROM dimensions d JOIN observations o USING(case_id) LEFT JOIN replay r ON r.case_id=o.case_id AND r.engine=?
   WHERE d.field='mode' AND o.batch='rc30-modes' GROUP BY d.value ORDER BY d.value`).all(report.engine);
 const table=(headers,values)=>'<table><thead><tr>'+headers.map(h=>'<th>'+escape(h)+'</th>').join('')+
   '</tr></thead><tbody>'+values.map(row=>'<tr>'+row.map(v=>'<td>'+escape(v)+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
 const evidence=rows.map(r=>[r.batch+' #'+r.ordinal+' · '+r.label,r.provisioned,[r.status,r.code].join(' '),
   r.verdict??'Withheld',r.rollback?'Verified':'Withheld',JSON.parse(r.findings??'[]').join(', '),
   [r.kind,r.reason,r.evidence,r.alternative].filter(Boolean).join(' · '),r.sha.slice(0,12)]);
 const inventory=fields.map(r=>[r.path,Object.entries(JSON.parse(r.fields)).map(([k,v])=>k+(v.length?' ('+v.join(', ')+')':'')).join(' · ')||'No options parsed']);
 return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'">
<title>Insight BIG-IP Studio · Qualification</title>
<style>
body{font:15px/1.5 system-ui;margin:3% auto;padding:0 3%;max-width:1550px;background:#f6f8fc;color:#162e49}
h1{font-size:clamp(24px,3vw,38px);letter-spacing:-1px;margin:8px 0}b{color:#007565}
section{display:flex;gap:16px;flex-wrap:wrap}article,details{background:white;padding:14px;border:1px solid #dbe3ed;border-radius:8px}article{flex:1}strong{display:block;font-size:26px}
table{border-collapse:collapse;width:100%;font-size:13px;background:white}td,th{text-align:left;padding:10px;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid #dbe3ed}th{background:#173858;color:white;position:sticky;top:0}
button,input{font:inherit;padding:9px;border:1px solid #8597ac;background:white;color:inherit;border-radius:5px;margin:6px 4px 6px 0}button,summary{cursor:pointer}button[aria-pressed=true]{background:#00685d;color:white}
details{margin:18px 0}input{max-width:90%;width:320px}output{margin-left:8px}
</style><b>INSIGHT BIG-IP STUDIO / RC.30</b><h1>Appliance qualification</h1>
<p>TMOS 17.5.1.6 · Build 0.0.25 · Configuration verification only · Deployment disabled</p>
<section><article><strong>${report.observations}</strong>Native observations</article><article><strong>${report.cases}</strong>Distinct inputs by context</article>
<article><strong>${report.topics}</strong>Help topics</article><article><strong>${rows.filter(r=>r.batch==='rc30-https'&&r.status==='ACCEPTED'&&r.verdict==='PASS'&&r.rollback).length} / ${rows.filter(r=>r.batch==='rc30-https').length}</strong>HTTPS matrix with offline rollback</article></section>
<details open><summary>Module qualification by capture</summary>
${table(['Workflow','Proposals','Accepted','Rejected','With accepted retest','Offline pass with rollback','Offline review'],batches.map(b=>[display[b.batch]??b.batch,b.total,b.accepted,b.rejected,b.corrected,b.restored,b.review]))}
<p>Each negative proposal retains its original outcome. Multiple missing references can share one corrected configuration. The observation table includes those retests separately.</p></details>
<details><summary>HTTPS fields and values in the current matrix</summary>${table(['Field','Choices'],axes.map(a=>[a.field,a.choices]))}</details>
<details open><summary>IPv4 and IPv6 service matrix</summary>
${table(['Listener','Proposals','Native acceptance','Offline pass with rollback'],byMode.map(r=>[r.mode,r.proposals,r.accepted,r.restored]))}
${table(['Dimension','Choices'],modes.map(a=>[a.field,a.choices]))}</details>
<p>Each observation retains the original outcome. A corrected control can use different provisioning. Rollback refers to offline restoration. Help topics are discovery leads only.</p>
<button aria-pressed="true">Observations</button><button aria-pressed="false">Help inventory</button>
<input type="search" aria-label="Search" placeholder="Filter cases, findings or fields"><output aria-live="polite"></output>
<div>${table(['Capture','Modules','Native','Offline','Rollback','Findings','Correction or hold','Digest'],evidence)}</div>
<div hidden>${table(['TMSH topic','Candidate fields and simple choices'],inventory)}</div>
<script>
const q=document.querySelector('input'),buttons=[...document.querySelectorAll('button')],views=[...document.querySelectorAll('body>div')];
function filter(){
 let count=0;
 for(const row of views.find(v=>!v.hidden).querySelectorAll('tbody tr')){
   row.hidden=!row.textContent.toLowerCase().includes(q.value.trim().toLowerCase());
   if(!row.hidden)count++;
 }
 document.querySelector('output').textContent=count+' rows';
}
buttons.forEach((b,i)=>b.onclick=()=>{views.forEach((v,j)=>{v.hidden=i!==j;buttons[j].setAttribute('aria-pressed',String(i===j))});q.value='';filter()});
q.oninput=filter;filter();
</script></html>`;
}
export function publish(db,report){
 writeFileSync('runtime/rc30.html',render(db,report));
}
