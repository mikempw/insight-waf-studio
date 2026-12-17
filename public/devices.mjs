// UI for authenticated, read-only BIG-IP sources. Device and policy names are
// untrusted data. Always use text nodes when rendering them.
export function devices({$,el,api,download,openCopy,canReplace}){
  let saved=[],selected='',rows=[],page=0,busy=false,generation=0;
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
  function clearForm(){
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
      const result=await api('bigip/'+op,body);
      if(stamp!==generation)throw Error('Operation cancelled.');
      saved=result.sources;
      return result;
    };
    try{await fn(request)}
    catch(e){
      if(stamp!==generation)return;
      feedback(e.message,true);
      if(selected && /expired|invalid\. Reconnect|Reconnect to/.test(e.message)){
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
      actions.append(button(d.connected?'View policies':'Reconnect',()=>d.connected?list(d):form(d)));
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
      const schema=s.schema?(s.schema.length===64?'Mounted schema '+s.schema.slice(0,12):s.schema):'No matching schema. Review only.';
      const hint=s.standalone?'Standalone source detected. Run the complete readiness checks before capture.':
        s.role==='STANDBY'?'Standby member. Connect to the active member for capture.':
        s.automatic||s.state!=='In Sync'||s.clustered!==1?'Check role, device groups and sync state before capture.':
        'Register both members in First-run setup. Replay verifies both peers before capture.';
      $('deviceCheck').textContent='TMOS '+s.version+' build '+s.build+' · '+s.role+' · '+s.state+' · '+schema+'. '+hint;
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
      d.host+' · '+(d.customCA?'Saved certificate':'Default trust')+
      (d.tlsName!==d.host?' · TLS name '+d.tlsName:'')+'. To change the address or trust settings, forget this device and add it again.':
      'Use the BIG-IP management interface on HTTPS port 443.';
    $('sourceDetails').hidden=!!d;
    $('sourceCancel').hidden=!saved.length;
    renderList();
  }
  function show(d,items){
    clearForm();resetRows();selected=d.id;rows=items;
    $('sourceForm').hidden=true;$('policyPanel').hidden=false;
    $('sourceHeading').textContent=d.name;
    $('sourceInfo').textContent=d.host+' · '+items.length+' policies · Read-only';
    renderRows();feedback('');
  }
  function renderRows(){
    const q=$('sourceFilter').value.trim().toLowerCase();
    const items=rows.filter(r=>(r.partition+'/'+r.name).toLowerCase().includes(q));
    $('sourceRows').replaceChildren();
    if(!items.length)$('sourceRows').append(el('p',rows.length?'No matching policies.':'Connected. This account can see no policies on the device.'));
    for(const policy of items.slice(page*pageSize,(page+1)*pageSize)){
      const row=el('div'),text=el('div');row.className='item';
      text.append(el('b',policy.name),el('p','/'+policy.partition+' · '+policy.mode));
      row.append(text,button('Open in editor',()=>open(policy)));$('sourceRows').append(row);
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
      const {raw}=await request('export',{id:d.id,policy:policy.id,format:$('sourceFormat').value});
      openCopy(raw,d.host+' / '+policy.name,{id:d.id,policy:policy.id});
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
  $('sourceConnect').onclick=()=>work(async request=>{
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
    if($('sourceMethod').value==='token'){
      input.token=$('sourceToken').value.trim();
      if(!input.token)throw Error('Enter a BIG-IP API token.');
    }else{
      input.user=$('sourceUser').value;
      input.password=$('sourcePassword').value;
    }
    clearSecrets();
    const result=await request('connect',input);
    show(saved.find(d=>d.id===result.id),result.rows);
    feedback('Connection verified. Select a policy to edit a copy.');
  },'Checking TLS, authentication and WAF policy access…');
  $('sourceRefresh').onclick=()=>list(current());
  $('addSource').onclick=()=>{form();$('sourceHost').focus()};
  $('sourceCancel').onclick=()=>{form();$('sourceForm').hidden=true};
  $('sourceFilter').oninput=()=>{page=0;renderRows()};
  $('sourceNext').onclick=()=>{if(!busy){page++;renderRows()}};
  $('sourcePrev').onclick=()=>{if(!busy){page--;renderRows()}};
  return {
    enter(){
      if(busy)return;
      work(async request=>{
        await request('devices',{});
        if(!current() || (!current().connected && !$('policyPanel').hidden))form(current());
      });
    },
    leave(){
      clearSecrets();
      if(busy){generation++;lock(false);renderList()}
    },
    clear(){
      generation++;saved=[];lock(false);form();
    }
  };
}
