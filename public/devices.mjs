// UI for authenticated BIG-IP sources. Device and policy names are
// untrusted data. Always use text nodes when rendering them.
export function devices({$,el,api,download,openCopy,canReplace,create,revisions,updating=()=>false,creation=()=>false}){
  let saved=[],selected='',rows=[],page=0,busy=false,generation=0;
  let receipt='',inspectAfterWrite='',pickDraftTarget=null;
  const current=()=>saved.find(d=>d.id===selected);
  const pageSize=20;
  function feedback(message,bad=false){
    $('sourceFeedback').textContent=message;
    $('sourceFeedback').className=bad?'bad':'';
  }
  function clearSecrets(){
    $('sourcePassword').value='';
    $('sourceToken').value='';
  }
  let approval;
  const stages=[['host','Address'],['tcp','TCP 443'],['tls','TLS trust'],['auth','Sign-in'],['policies','WAF policies']];
  function progress(step,state){
    const index=stages.findIndex(([key])=>key===step);
    $('sourceProgress').hidden=false;
    $('sourceProgress').replaceChildren(...stages.map(([,name],i)=>{
      const block=el('div');
      const label=i<index?'Passed':i===index?state:'Not run';
      block.className=label==='Passed'?'passed':label==='Failed'?'failed':label==='Not run'?'':'pending';
      block.append(el('strong',name),el('span',label));
      return block;
    }));
  }
  function resetCheck(){
    approval=undefined;
    $('sourceTrust').checked=false;
    $('sourceProgress').hidden=true;
    $('sourceConsent').hidden=true;
    $('sourceCertificate').hidden=true;
    for(const id of ['sourceCertTitle','sourceCertInfo','sourceFingerprint'])$(id).textContent='';
  }
  function clearForm(){
    resetCheck();
    clearSecrets();
    for(const id of ['sourceName','sourceHost','sourceUser','sourceDNS','sourceCA'])$(id).value='';
    $('sourceTLS').open=false;
    $('sourceMethod').value='login';
    method();
  }
  function method(){
    clearSecrets();
    $('sourceSignIn').hidden=$('sourceMethod').value!=='login';
    $('sourceTokenLabel').hidden=!$('sourceSignIn').hidden;
  }
  function lock(value){
    busy=value;
    $('sourceFields').disabled=value;
    $('addSource').disabled=value;
    for(const b of $('sources').querySelectorAll('button'))if(!['sourcePrev','sourceNext'].includes(b.id))b.disabled=value;
    $('sourceFilter').disabled=value;
    $('sourceFormat').disabled=value;
  }
  async function work(fn,status=''){
    if(busy)return;
    const stamp=generation;
    lock(true);feedback(status);
    const request=async(op,body)=>{
      if(stamp!==generation)throw Error('Operation cancelled.');
      const result=await api('bigip/'+op,body);
      if(stamp!==generation)throw Error('Operation cancelled.');
      saved=result.sources;
      return result;
    };
    try{await fn(request)}
    catch(e){
      if(stamp!==generation)return;
      if(e.step)progress(e.step,'Failed');
      else if(!$('sourceProgress').hidden&&!approval)$('sourceProgress').hidden=true;
      const failed=stages.find(([key])=>key===e.step);
      feedback((failed?failed[1]+' failed. ':'')+e.message,true);
      if(selected && !e.step && /expired|invalid\. Reconnect|Reconnect to|approved fingerprint/.test(e.message)){
        const d=current();
        if(d){d.connected=false;form(d);feedback(e.message,true)}
      }
      if(/certificate/i.test(e.message))$('sourceTLS').open=true;
      $('sourceFeedback').scrollIntoView({block:'nearest'});
    }finally{
      if(stamp===generation){lock(false);renderList()}
    }
  }
  function button(name,fn){
    const b=el('button',name);
    b.disabled=busy;
    b.onclick=fn;
    return b;
  }
  function renderList(){
    $('sourceList').replaceChildren();
    if(!saved.length)$('sourceList').append(el('p','No devices yet. Test a connection to save it here.'));
    for(const d of saved){
      const row=el('div'),actions=el('div');
      row.className='item'+(selected===d.id?' active':'');
      actions.className='actions';
      const badge=el('p',d.host+' · '+(d.connected?'Connected':'Signed out'));
      if(d.connected)badge.className='live';
      actions.append(button(d.connected?(d.waf?'View device':'View policies'):'Reconnect',()=>d.connected?list(d):form(d)));
      if(d.connected)actions.append(button('Disconnect',()=>remove(d,false)));
      actions.append(button('Forget',()=>remove(d,true)));
      row.append(el('b',d.name),badge,actions);$('sourceList').append(row);
    }
  }
  function resetReport(){
    $('deviceCheck').replaceChildren();$('saveCompatibility').hidden=true;$('saveCompatibility').onclick=null;
  }
  $('inspectDevice').onclick=()=>{
    resetReport();
    work(async request=>{
      const {summary:s}=await request('compatibility',{id:selected});
      const schema=s.waf?'ASM is not provisioned':s.schema?(s.schema.length===64?'Mounted schema '+s.schema.slice(0,12):s.schema):s.creation?s.creation+' · Wizard policies and limited inactive edits.':'No matching schema. Review only.';
      const hint=s.waf?'WAF policy actions are unavailable.':s.standalone?'Standalone source detected. Run the complete readiness checks before capture.':
        s.role==='STANDBY'?'Standby member. Connect to the active member for capture.':
        s.automatic||s.state!=='In Sync'||s.clustered!==1?'Check role, device groups and sync state before capture.':
        'Register both members in Live traffic replay setup. Replay verifies both peers before capture.';
      const creationInfo=s.creation&&s.singleCandidate&&!s.standalone?'Creation preview will check device membership. ':'';
      $('deviceCheck').textContent='TMOS '+s.version+' build '+s.build+' · '+s.role+' · '+s.state+' · '+schema+'. '+creationInfo+hint;
      $('saveCompatibility').hidden=false;
      $('saveCompatibility').onclick=()=>download('bigip-compatibility.json',JSON.stringify(s,null,2));
      feedback('Read-only check complete. The report omits addresses, device and policy names, credentials and traffic.');
    },'Checking software, failover and ConfigSync…');
  };
  function resetRows(){
    resetReport();
    page=0;rows=[];$('sourceFilter').value='';
    $('sourceRows').replaceChildren();$('policyPanel').hidden=true;
    $('sourceHeading').textContent='WAF policies';$('sourceInfo').textContent='';
  }
  function form(d){
    clearForm();resetRows();feedback('');
    selected=d?.id||'';
    $('sourceForm').hidden=false;
    $('sourceTitle').textContent=d?'Reconnect to '+d.name:'Add BIG-IP';
    $('sourceIntro').textContent=d?
      d.host+' · '+(d.fingerprint?'Pinned SHA-256 '+d.fingerprint:d.customCA?'Saved certificate':'Default trust')+
      (d.tlsName!==d.host?' · TLS name '+d.tlsName:'')+'. To change the address or trust settings, forget this device and add it again.':
      'Use the BIG-IP management interface on HTTPS port 443.';
    $('sourceDetails').hidden=!!d;
    $('sourceCancel').hidden=!saved.length;
    renderList();
  }
  function creationOptions(d){
    $('sourceNew').hidden=!!d.waf;
    if(d.waf){
      $('sourceNewTitle').textContent='ASM is not provisioned';
      $('sourceNewHint').textContent='You can inspect this BIG-IP. To work with WAF policies, connect to a device running ASM or Advanced WAF.';
      return;
    }
    $('sourceNewTitle').textContent=pickDraftTarget?'Return to your draft':rows.length?'Add an inactive policy':'No policies visible to this account';
    $('sourceNew').textContent=pickDraftTarget?'Use this BIG-IP':rows.length?'Create a policy':'Create your first policy';
    $('sourceNewHint').textContent=!creation()?'Draft locally. Device writes are disabled. Creation preview requires a Studio administrator and ALLOW_INACTIVE_CREATE=yes.':
      pickDraftTarget?'Review your draft for '+d.name+' without changing the device.':
      'Start from a template. No virtual server, pool or replay controller required.';
  }
  function show(d,items){
    clearForm();resetRows();selected=d.id;rows=items;
    $('sourceForm').hidden=true;$('policyPanel').hidden=false;
    $('sourceHeading').textContent=d.name;
    creationOptions(d);
    $('sourceInfo').textContent=d.host+' · '+(d.waf?'Device inspection only':items.length+' policies')+(d.fingerprint?' · Pinned SHA-256 '+d.fingerprint:'');
    renderRows();feedback('');
  }
  function renderRows(){
    const q=$('sourceFilter').value.trim().toLowerCase();
    const items=rows.filter(r=>(r.partition+'/'+r.name).toLowerCase().includes(q));
    $('sourceRows').replaceChildren();
    if(!items.length&&rows.length)$('sourceRows').append(el('p','No matching policies.'));
    for(const policy of items.slice(page*pageSize,(page+1)*pageSize)){
      const row=el('div'),text=el('div');row.className='item';
      text.append(el('b',policy.name),el('p','/'+policy.partition+' · '+policy.mode));
      const actions=el('div');actions.className='actions';
      actions.append(button('Open in editor',()=>open(policy)));
      if(!pickDraftTarget&&updating()&&policy.partition==='Common'){
        const id=selected;
        actions.append(button('Version history',()=>revisions.open({id,policy:policy.id})));
      }
      row.append(text,actions);$('sourceRows').append(row);
    }
    $('sourcePager').hidden=items.length<=pageSize;
    $('sourceCount').textContent='Page '+(page+1)+' of '+Math.ceil(items.length/pageSize);
    $('sourcePrev').disabled=page===0;
    $('sourceNext').disabled=(page+1)*pageSize>=items.length;
  }
  function open(policy){
    if(!canReplace())return;
    const d=current();
    work(async request=>{
      const {raw,original}=await request('export',{id:d.id,policy:policy.id,format:$('sourceFormat').value});
      openCopy(raw,d.host+' / '+policy.name,{id:d.id,policy:policy.id,original,host:d.host});
      feedback('');
    },'Exporting a copy from BIG-IP…');
  }
  function list(d){
    selected=d.id;
    clearForm();resetRows();$('sourceForm').hidden=true;
    work(async request=>show(d,(await request('list',{id:d.id})).rows),'Reading policies…');
  }
  function remove(d,forget){
    if(forget && !confirm('Remove '+d.name+' from Studio? This clears its saved connection for all Studio sessions.'))return;
    work(async request=>{
      await request(forget?'forget':'disconnect',{id:d.id});
      if(d.id===selected || !saved.length)form();
      feedback(forget?'Device removed from Studio.':'Disconnected. The address is still saved.');
    });
  }
  $('sourceMethod').onchange=method;
  for(const id of ['sourceHost','sourceDNS','sourceCA'])$(id).oninput=()=>{resetCheck();feedback('')};
  async function target(){
    const input={};
    if(selected)input.id=selected;
    else{
      input.host=$('sourceHost').value;
      input.name=$('sourceName').value;
      input.tlsName=$('sourceDNS').value;
      const file=$('sourceCA').files[0];
      if(file){
        if(file.size>49152)throw Error('Select a PEM certificate chain up to 48 KiB.');
        input.ca=await file.text();
      }
    }
    return input;
  }
  async function probe(request,input){
    resetCheck();
    progress('host','Checking…');
    feedback('Checking address, TCP 443 and TLS from Studio…');
    const {certificate:cert,ticket}=await request('probe',input);
    $('sourceCertificate').hidden=false;
    $('sourceCertTitle').textContent=cert.trusted?'Certificate verified':cert.reason;
    $('sourceCertInfo').textContent=cert.address+':443 · TCP '+cert.tcpMs+' ms · '+cert.protocol+' '+cert.handshakeMs+
      ' ms · '+cert.commonName+' · Expires '+new Date(cert.expires).toLocaleString();
    $('sourceFingerprint').textContent=cert.fingerprint;
    if(ticket){
      approval={ticket,fingerprint:cert.fingerprint};
      $('sourceConsent').hidden=false;
    }
    progress('tls',cert.trusted?'Passed':ticket?'Review':'Failed');
    feedback(cert.trusted?'TLS verified. Enter your credentials to check WAF policy access.':
      ticket?'Verify the fingerprint within two minutes or configure a trusted CA. No credentials sent.':
      cert.reason+' No credentials sent.',!cert.trusted&&!ticket);
    return cert.trusted;
  }
  $('sourceProbe').onclick=()=>work(async request=>{
    await probe(request,await target());
    $('sourceCertificate').scrollIntoView({block:'nearest'});
  });
  $('sourceConnect').onclick=()=>work(async request=>{
    const credentials=$('sourceMethod').value==='token'?{token:$('sourceToken').value.trim()}:
      {user:$('sourceUser').value,password:$('sourcePassword').value};
    clearSecrets();
    const input=await target();
    if(approval){
      if(!$('sourceTrust').checked){
        feedback('Verify the fingerprint or configure a trusted CA before signing in. No credentials sent.',true);
        $('sourceTrust').scrollIntoView({block:'nearest'});
        return;
      }
      input.trust=approval;
    }else if(!await probe(request,input)){
      $('sourceCertificate').scrollIntoView({block:'nearest'});
      return;
    }
    if(!credentials.token&&!(credentials.user?.trim()&&credentials.password)){
      feedback('Enter a BIG-IP username and password or an iControl REST token.',true);
      return;
    }
    approval=undefined;
    $('sourceConsent').hidden=true;
    $('sourceTrust').checked=false;
    progress('auth','Checking…');
    feedback('Verifying sign-in and WAF policy access…');
    let result;
    try{result=await request('connect',{...input,...credentials})}
    catch(e){
      if(input.trust&&e.step!=='tls')e.message+=' Check the connection and verify the fingerprint again before retrying.';
      if(e.step==='tls')$('sourceCertificate').hidden=true;
      throw e;
    }
    show(saved.find(d=>d.id===result.id),result.rows);
    feedback(result.waf?'Connection verified. Device inspection is available without WAF.':'Connection verified.');
  });
  $('sourceNew').onclick=()=>{if(!busy&&current()?.connected&&!current().waf)(pickDraftTarget||create)(current())};
  $('sourceRefresh').onclick=()=>list(current());
  $('addSource').onclick=()=>{form();$('sourceHost').focus()};
  $('sourceCancel').onclick=()=>{form();$('sourceForm').hidden=true};
  $('sourceFilter').oninput=()=>{page=0;renderRows()};
  $('sourceNext').onclick=()=>{if(!busy){page++;renderRows()}};
  $('sourcePrev').onclick=()=>{if(!busy){page--;renderRows()}};
  return {
    async lookupDraftTarget(id){
      const stamp=generation;
      const result=await api('bigip/devices',{});
      if(stamp!==generation)return;
      saved=result.sources;
      return saved.find(d=>d.id===id);
    },
    selectForDraft(callback){pickDraftTarget=callback},
    connected:()=>saved.filter(d=>d.connected&&!d.waf),
    inspectAfterWrite(id){inspectAfterWrite=id},
    created(result,updated=false){
      saved=result.sources;
      const d=saved.find(s=>s.id===result.id);
      if(!d)return;
      show(d,result.rows);
      const row=result.rows.find(r=>r.id===result.policy);
      if(row){$('sourceFilter').value=row.name;renderRows()}
      receipt=result.fullPath+(updated?' was updated':' was created')+' and verified inactive. No virtual servers are attached.';
    },
    enter(){
      if(busy)return;
      if(current()?.connected)creationOptions(current());
      work(async request=>{
        await request('devices',{});
        if(inspectAfterWrite){
          selected=inspectAfterWrite;inspectAfterWrite='';
          const d=current();
          if(d?.connected)show(d,(await request('list',{id:selected})).rows);
          else form(d);
        }else if(!current() || (!current().connected && !$('policyPanel').hidden))form(current());
        else if(receipt)feedback(receipt);
        receipt='';
      });
    },
    leave(){
      pickDraftTarget=null;
      clearSecrets();resetCheck();
      if(busy){generation++;lock(false);renderList()}
    },
    clear(){
      pickDraftTarget=null;receipt=inspectAfterWrite='';generation++;saved=[];lock(false);form();
    }
  };
}
