import {categories,showSummary} from './comparison.mjs';
import {read} from './document.mjs';
import {methods,check} from './policy.mjs';
import {samplePolicy,example} from './traffic.mjs';

export function playback({$,el,download,work,metrics}){
  let job,report,page=0,generation=0,timer;
  for(const m of methods)$('filterVerb').add(new Option(m,m));
  function status(text,bad=false){
    $('trafficStatus').textContent=text;
    $('trafficStatus').className=bad?'bad':'';
  }
  function stop(){
    ++generation;
    job?.terminate();job=null;clearTimeout(timer);
    $('runTraffic').disabled=$('runExample').disabled=false;
  }
  function invalidate(){
    stop();report=null;page=0;
    $('saveReport').disabled=true;$('trafficResults').hidden=true;
    $('trafficRows').replaceChildren();$('trafficMetrics').replaceChildren();
    $('trafficAnalysis').replaceChildren();$('resultScope').value='all';status('');
  }
  function clear(){
    invalidate();
    for(const id of ['baseFile','candidateFile','trafficFile','filterVerb','filterPrefix'])$(id).value='';
  }
  function pair(){
    const draft=$('pair').value==='draft';
    $('pairFiles').hidden=draft;
    $('pairNames').textContent=draft?work.label():'Select two declarative JSON exports.';
  }
  function rows(){
    const mode=$('resultScope').value;
    const items=report.cases.filter(r=>mode==='all'||r[mode]||mode==='group-'+r.category);
    const pages=Math.max(1,Math.ceil(items.length/20));
    const body=$('trafficRows');body.replaceChildren();
    for(const r of items.slice(page*20,page*20+20)){
      const row=el('tr');
      row.append(el('td','#'+r.id+' · '+r.method));
      for(const a of [r.before,r.after]){
        const c=el('td'),b=el('b',a.result);
        b.className=a.result==='Block flag'?'bad':a.result==='Review'?'warn':'';
        c.append(b,el('div',a.reason));row.append(c);
      }
      const detail=el('td');
      if(r.changed)detail.append(el('b','Changed'));
      detail.append(el('div',categories[r.category][0]));
      for(const [items,label] of [[r.added,'Added'],[r.removed,'Removed']])if(items.length)detail.append(el('div',label+' · '+items.join(', ')));
      for(const change of r.actionChanges)detail.append(el('div',change));
      row.append(detail);body.append(row);
    }
    $('trafficBack').disabled=!page;$('trafficNext').disabled=page+1>=pages;
    $('trafficPage').textContent=items.length?'Page '+(page+1)+' of '+pages:'No matching results';
  }
  function show(r){
    report=r;$('trafficResults').hidden=false;$('saveReport').disabled=false;
    metrics($('trafficMetrics'),[['Requests',r.cases.length],['Changed',r.changed],['New block flags',r.newBlocks],['Lost block flags',r.lostBlocks],['Needs review',r.review]]);
    showSummary(el,$('trafficAnalysis'),$('resultScope'),r.groups,true);
    if(r.unmodeled.length)$('trafficAnalysis').append(el('p','Changed settings that need VE validation · '+r.unmodeled.join(', ')));
    rows();
    status((r.sample?'Sample run · ':r.practice?'Example requests · ':'Local replay · ')+r.cases.length+' of '+r.total+' requests shown. No finding only means the modeled checks found no issue.');
  }
  async function run(sample,practice=false){
    invalidate();
    const id=generation;
    $('runTraffic').disabled=$('runExample').disabled=true;
    status('Reading files in this tab…');
    try{
      let pairData,traffic;
      if(sample){
        pairData=[samplePolicy(6),samplePolicy(3)];traffic=example;
      }else if(practice){
        pairData=work.pair();traffic=example;
      }else{
        check($('trafficFile').files[0],'Choose a sanitized traffic file first.');
        pairData=$('pair').value==='draft'?work.pair():await Promise.all(['baseFile','candidateFile'].map(k=>read($(k).files[0])));
        traffic=await read($('trafficFile').files[0],8388608);
      }
      if(id!==generation)return;
      const method=sample||practice?'':$('filterVerb').value, prefix=sample||practice?'':$('filterPrefix').value;
      check(!prefix||prefix.startsWith('/'),'Start the path filter with /.');
      status('Comparing requests in a temporary local worker…');
      const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),b=>b.toString(16).padStart(2,'0')).join('');
      const [baseline,candidate]=await Promise.all(pairData.map(digest));
      if(id!==generation)return;
      job=new Worker('/traffic.mjs',{type:'module'});
      timer=setTimeout(()=>{stop();status('Replay stopped after 20 seconds. Try a smaller capture.',true)},20000);
      job.onmessage=({data})=>{
        if(id!==generation)return;
        stop();
        if(data.error)status(data.error,true);
        else show({...data.report,sample,practice,sha256:{baseline,candidate},time:new Date().toISOString()});
      };
      job.onerror=()=>{if(id===generation){stop();status('Worker stopped. Check your files and browser.',true)}};
      job.postMessage([...pairData,traffic,method,prefix]);
    }catch(e){if(id===generation){stop();status(e.message,true)}}
  }
  for(const id of ['pair','baseFile','candidateFile','trafficFile','filterVerb','filterPrefix'])$(id).oninput=()=>{invalidate();pair()};
  $('practiceTraffic').onclick=()=>run(false,true);
  $('runTraffic').onclick=()=>run(false);$('runExample').onclick=()=>run(true);
  $('clearTraffic').onclick=()=>{clear();status('Capture selection and results cleared.')};
  $('trafficBack').onclick=()=>{page--;rows()};$('trafficNext').onclick=()=>{page++;rows()};
  $('resultScope').onchange=()=>{page=0;rows()};
  $('saveReport').onclick=()=>{if(report)download('local-replay.json',JSON.stringify(report,null,2))};
  return {enter:pair,clear,report:()=>report,busy:()=>$('runTraffic').disabled,
    useDraft(){
      if($('pair').value!=='draft'||report?.sample){clear();$('pair').value='draft'}
      pair();
    },
    changed(){if($('pair').value==='draft')invalidate()}};
}
