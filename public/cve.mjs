import {protection} from './protection.mjs';
import {parse} from './document.mjs';
import {check} from './policy.mjs';

export function cveReview({$,el,api,secured,download,work,role,canEdit,reviewDraft}){
  const dialog=$('cveDialog'),file=$('cveFile'),status=$('cveStatus');
  let rows=[],page=0,epoch=0,kind;
  const coverage=protection({$,el,api,work,download,role,canEdit,clear,reviewDraft,changed(){page=0;draw()}});
  const date=n=>new Date(n).toISOString().slice(0,10);
  function reset(){
    epoch++;coverage.reset();rows=[];page=0;file.value='';$('cveQuery').value='';$('cveFilter').value='all';
    for(const id of ['cveSummary','cveStatus','cveRows','cveMode'])$(id).replaceChildren();
  }
  function clear(){dialog.close();reset()}
  function filtered(){
    const q=$('cveQuery').value.trim().toLowerCase(),mode=$('cveFilter').value;
    return rows.filter(r=>coverage.includes(r)&&[r.application,r.deployment,r.component,r.cve].join(' ').toLowerCase().includes(q)&&
      ({all:true,active:r.status!=='fixed',fixed:r.status==='fixed',kev:r.nvd?.kev,review:r.review||r.stale})[mode]);
  }
  function draw(){
    const data=filtered(),body=$('cveRows');
    body.replaceChildren();
    $('cveSummary').textContent=rows.length?
      data.length+' matches · '+data.filter(r=>r.status!=='fixed').length+' active · '+
      data.filter(r=>r.nvd?.kev&&r.status!=='fixed').length+' active known exploited · '+
      data.filter(r=>r.review||r.stale).length+' to recheck · page '+(page+1):
      'No findings imported. An administrator can import a normalized scanner report.';
    for(const row of data.slice(page*15,page*15+15)){
      const n=row.nvd,box=el('div');box.className='setupRow';
      const title=el('b',row.cve+' · '+row.application+' / '+row.deployment);
      const finding=el('p',row.component+' '+row.version+' · '+
        (row.status==='fixed'?'Reported fixed':row.status==='reopened'?'Reopened':'Open')+' · '+date(row.time));
      if(row.status!=='fixed')finding.className='bad';
      const context=el('p',n?[(n.kev?'Known exploited':'No KEV flag in this record'),
        n.score==null?'Score unavailable':'CVSS '+n.cvss+' · '+n.score,n.state,n.source+' loaded '+date(n.updated)].join(' · '):
        'NVD data pending. Refresh later or import an NVD 2.0 JSON response.');
      const detail=el('details');
      detail.append(el('summary','Scan evidence'),el('p','Latest scan '+row.scanId+' · SHA-256 '+row.evidence),
        el('p','Last affected version '+row.lastAffected.version+' · scan '+row.lastAffected.scanId+' · '+date(row.lastAffected.time)));
      const a=el('a','View NVD record');a.href='https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(row.cve);
      a.rel='noreferrer noopener';a.target='_blank';detail.append(a);
      box.append(title,finding,context);
      if(row.review||row.stale)box.append(el('p',row.review?'Recheck this fix against current advisories and a fresh scan.':'NVD metadata is missing or over 48 hours old.'));
      coverage.attach(box,row);box.append(detail);body.append(box);
    }
    $('cvePrev').disabled=page===0;$('cveNext').disabled=(page+1)*15>=data.length;
  }
  async function refresh(){
    const id=++epoch;coverage.reset();rows=[];draw();$('cveAdmin').hidden=true;
    try{
      const result=await api('cve/status');
      if(id!==epoch)return;
      rows=result.rows;page=0;coverage.load(result);draw();
      $('cveMode').textContent=result.online?'Automatic NVD updates are on. Only watched CVE IDs are sent to NIST.':'Offline mode. Import NVD 2.0 JSON after importing a scan.';
      $('cveAdmin').hidden=role()!=='admin';
    }catch(e){if(id===epoch)status.textContent=e.message}
  }
  $('cveOpen').onclick=()=>secured(()=>{reset();dialog.showModal();return refresh()});
  $('cveClose').onclick=clear;dialog.oncancel=reset;
  $('cveRefresh').onclick=refresh;
  $('cvePrev').onclick=()=>{page--;draw()};$('cveNext').onclick=()=>{page++;draw()};
  $('cveFilter').onchange=$('cveQuery').oninput=()=>{page=0;draw()};
  $('cveExport').onclick=()=>download('cve-review.json',JSON.stringify(filtered(),null,2));
  $('cveTemplate').onclick=()=>download('scan-template.json',JSON.stringify({
    application:'orders',deployment:'lab-1',scanId:'replace-with-report-id',scannedAt:'YYYY-MM-DDTHH:MM:SSZ',
    findings:[{component:'package-name',version:'1.2.3',cve:'CVE-YYYY-NNNN',status:'affected'}]},null,2));
  $('cveScan').onclick=()=>{kind='scan';file.click()};
  $('cveFeed').onclick=()=>{kind='feed';file.click()};
  $('mapTemplate').onclick=()=>download('references.json',JSON.stringify({version:1,mappings:[{
    cve:'CVE-YYYY-NNNN',signatureId:'REPLACE',reviewedAt:'YYYY-MM-DD',source:'https://my.f5.com/manage/s/article/REPLACE'
  }]},null,2));
  $('mapImport').onclick=()=>{kind='mappings';file.click()};
  $('mapClear').onclick=async()=>{
    if(!confirm('Remove all administrator CVE mappings? Device references remain available.'))return;
    try{await api('cve/mappings',{clear:true,previous:coverage.mappingDigest()});if(dialog.open)await refresh()}
    catch(e){status.textContent=e.message}
  };
  file.onchange=async()=>{
    const f=file.files[0],type=kind,id=epoch;file.value='';
    if(!f)return;
    try{
      check(f.size<=(type==='feed'?8388608:1100000),'Use a scan or reference file under 1.1 MB or an NVD subset up to 8 MiB.');
      const text=await f.text();
      let body=type==='mappings'?parse(text):JSON.parse(text);
      if(type==='mappings'){
        check(body?.version===1&&Array.isArray(body.mappings),'Use the signature reference template.');
        if(epoch!==id||!confirm('Replace the shared reference list with '+body.mappings.length+' reviewed mappings?'))return;
        body={version:1,mappings:body.mappings,previous:coverage.mappingDigest()};
      }
      if(epoch!==id)return;
      const out=await api('cve/'+type,body);
      if(epoch!==id)return;
      status.textContent=out.count+' records processed.';await refresh();
    }catch(e){if(epoch===id)status.textContent=e instanceof SyntaxError?'Invalid JSON file.':e.message}
  };
  return {clear};
}
