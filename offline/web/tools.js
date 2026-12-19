const sections={
 4:{title:'Server certificate',intro:'Verify a PEM chain against the trust anchors you select.',head:'Public certificate files',labels:['Server chain · leaf first','Trusted CA bundle','Expected public key · optional'],note:'Public PEM only. Never select a private key.',limits:'Checks the certificate path, server authentication, validity and server name. The optional key check compares the public SPKI bytes. No revocation lookup or live handshake is performed.',sample:['%%TLSCHAIN%%','%%TLSCA%%','%%TLSPUB%%'],files:['chain.pem','root.pem','expected.pub']},
 5:{title:'WAF policy review',intro:'Inspect a declarative BIG-IP WAF policy and compare explicit blocking settings.',head:'Policy JSON',labels:['Previous policy · optional'],note:'Use a JSON document with a policy object.',limits:'Selected checks only. Template defaults, signature databases and remote references are not expanded. This does not compile or publish a policy.',sample:['%%PREVIOUS%%'],files:['baseline.json'],source:'%%PROPOSED%%',label:'Proposed policy · JSON'},
 6:{title:'iRule review',intro:'Check event declarations and look up literal references in a local configuration.',head:'Rule source',labels:['Reference bigip.conf · optional'],note:'Paste the raw body starting with an event.',limits:'Tcl is never executed or compiled. A static review always requires follow-up. Use Configuration to test an attachment to a virtual server.',sample:['%%BASE%%'],files:['bigip.conf'],source:'%%RULE%%',label:'Raw iRule · Tcl'}
};
let tool=0,bg=null,seq=0,waiting=false;
const states={4:{},5:{},6:{}};
function fileState(){return states[tool]}
function invalidate(){
 seq++;bg?.terminate();bg=null;waiting=false;$('swarn').textContent='';$('soutput').replaceChildren();$('sjson').disabled=true;
 $('sresult').dataset.state='';$('sresult').replaceChildren(el('strong','Ready for input'),el('p','Choose local files or try the bundled example.'));
 if(tool){fileState().report=null;enableTool()}
}
function enableTool(){
 const f=fileState().files||[];
 $('srun').disabled=waiting||!!bg||(tool===4?!($('hostname').value.trim()&&f[0]&&f[1]):!$('raw').value.trim());
}
function renderFiles(){
 const s=fileState(),box=$('extraFiles');box.replaceChildren();
 sections[tool].labels.forEach((label,i)=>{
  const row=el('div','');row.className='chooseRow';const col=el('div','');col.append(el('strong',label),el('small',s.names?.[i]||'No file selected'));
  const buttons=el('div','');buttons.className='controls';
  if(s.names?.[i]){const clear=el('button','Remove');clear.className='link';clear.onclick=()=>{s.files[i]='';s.names[i]='';invalidate();renderFiles()};buttons.append(clear)}
  const pick=el('label',s.names?.[i]?'Replace':'Choose file');pick.className='btn';const input=document.createElement('input');input.type='file';input.className='file';input.id='select'+i;input.setAttribute('aria-label',label);input.onchange=()=>readTool(input,i);pick.append(input);buttons.append(pick);row.append(col,buttons);box.append(row)
 })
}
async function readTool(input,index){
 const file=input.files[0];if(!file)return;input.value='';
 invalidate();const ticket=seq;waiting=true;const s=fileState();
 if(index<0){$('raw').value='';s.source=''}else{s.files[index]='';s.names[index]='';renderFiles()}
 enableTool();
 try{
 const cap=(tool===4?4:tool===5?16:32)*1024*1024;
 if(!file.size||file.size>cap)throw Error('Choose a nonempty text file up to '+cap/1024/1024+' MiB.');
 const value=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
 if(ticket!==seq)return;
 if(!value.trim())throw Error('Empty file.');
 if(value.includes('PRIVATE KEY-----'))throw Error('Private key input rejected. Select public data only.');
 if(index<0){$('raw').value=value;s.source=value}else{s.files[index]=value;s.names[index]=file.name;renderFiles()}
 }catch(e){if(ticket===seq)$('swarn').textContent=e instanceof TypeError?'Select a UTF-8 text file.':e.message}
 finally{if(ticket===seq){waiting=false;enableTool()}}
}
function showTool(m){
 if(tool&&tool!==11){const s=fileState();s.host=$('hostname').value;s.source=$('raw').value}
 seq++;bg?.terminate();bg=null;waiting=false;tool=m;
 $('configuration').hidden=m!==0;$('special').hidden=m===0||m===11;$('lab').hidden=m!==11;
 document.querySelectorAll('#modes button').forEach(btn=>btn.setAttribute('aria-pressed',Number(btn.dataset.mode)===m));
 if(!m||m===11)return;
 const info=sections[m],s=fileState();s.files??=[];s.names??=[];
 $('stitle').textContent=info.title;$('sintro').textContent=info.intro;$('shead').textContent=info.head;
 $('hostnameRow').hidden=m!==4;$('hostname').value=s.host||'';$('rawbox').hidden=m===4;$('raw').value=s.source||'';
 $('rawlabel').textContent=info.label||'';$('smallnote').textContent=info.note;$('slimit').textContent=info.limits;
 $('raw').placeholder=m===5?'{"policy": {"name": "shop", "enforcementMode": "blocking"}}':'when HTTP_REQUEST {\n    pool /Common/blue\n}';
 renderFiles();const report=s.report;invalidate();if(report)renderTool(report)
}
function renderTool(r){
 const s=fileState(),out=$('soutput');out.replaceChildren();s.report=r;$('sjson').disabled=false;
 const labels={PASS:'Offline checks passed',FAIL:'Checks failed',ERROR:'Unable to verify',REVIEW:'Review needed'};
 $('sresult').dataset.state=r.status;$('sresult').replaceChildren(el('strong',labels[r.status]),el('p',r.finding_count+(r.finding_count===1?' finding':' findings')+' · Local only'));
 function metric(name,value){const row=el('div','');row.className='metric';row.append(el('span',name),el('strong',value));out.append(row)}
 if(r.status!=='ERROR'){
  const fmt=(b,y='Passed',n='Failed')=>b===null?'Not checked':b?y:n;
  if(tool===4){metric('Server',r.hostname);metric('Server authentication path',fmt(r.trusted_path));metric('Subject alternative name',fmt(r.hostname_match,'Matched','Mismatch'));metric('Public key',fmt(r.public_key_match,'Matched','Mismatch'));metric('Path in 30 days',fmt(r.path_in_30_days,'Valid','Review'));metric('Trust anchors supplied',r.trust_anchors)}
  if(tool===5){metric('Enforcement',r.enforcement||'Unspecified');metric('Explicit blocks',r.explicit_blocks);metric('URL entries',r.url_count);if(r.compared){metric('Blocks turned off',r.disabled_blocks);metric('Blocks omitted',r.omitted_blocks);for(const b of r.block_changes.slice(0,20))metric(b.violation,b.change)}}
  if(tool===6){metric('Event declarations',r.events.length);if(r.events.length)metric('Events',r.events.slice(0,8).join(', '));metric('Literal references',r.references.length);for(const name of r.references.slice(0,20))out.append(el('code',name))}
 }
 for(const f of r.findings.slice(0,100)){
  const d=el('div','');d.className='finding';d.append(el('b',f.level+' / '+f.code),el('p',f.message),el('small',[f.object,f.source+(f.line?' line '+f.line:'')].filter(Boolean).join(' · ')));
  if(f.source==='candidate'&&f.line&&tool!==4){const j=el('button','Go to line');j.className='link';j.onclick=()=>{const a=$('raw'),lines=a.value.split('\n'),n=Math.min(f.line,lines.length)-1;const start=lines.slice(0,n).reduce((v,x)=>v+x.length+1,0);a.focus();a.setSelectionRange(start,start+lines[n].length);a.scrollTop=Math.max(0,(n-2)*22)};d.append(j)}
  out.append(d)
 }
 if(r.finding_count>100)out.append(el('small','First 100 results shown. Export JSON for up to 500.'));
 out.scrollTop=0;enableTool()
}
function inspect(){
 invalidate();const s=fileState(),files=s.files;
 s.source=$('raw').value;s.host=$('hostname').value;
 const data=tool===4?{base:files[0],change:files[1],network:files[2]||'',target:s.host.trim()}:{base:files[0]||'',change:s.source,network:'',target:''};
 const w=bg=new Worker(workerURL);enableTool();$('sresult').textContent='Checking locally…';
 function done(){w.terminate();bg=null;enableTool()}
 w.onerror=()=>{if(bg!==w)return;done();$('sresult').textContent='Engine failed. Use the CLI or check WebAssembly support.'};
 w.onmessage=e=>{if(bg!==w)return;done();if(e.data.error)$('sresult').textContent=e.data.error;else renderTool(e.data)};
 w.postMessage({...data,mode:tool})
}
document.querySelectorAll('#modes button').forEach(btn=>btn.onclick=()=>showTool(Number(btn.dataset.mode)));
$('srun').onclick=inspect;$('hostname').oninput=invalidate;$('raw').oninput=invalidate;$('rawFile').onchange=()=>readTool($('rawFile'),-1);
$('sjson').onclick=()=>save('bigip-'+['certificate','waf','irule'][tool-4]+'.json',JSON.stringify(fileState().report,null,2));
$('sreset').onclick=()=>{const previous=tool;states[tool]={};tool=0;showTool(previous)};
$('sample').onclick=()=>{
 if(($('hostname').value||$('raw').value||fileState().files.some(Boolean))&&!confirm('Replace the inputs in this tool with its example?'))return;
 const info=sections[tool],s=fileState();s.files=[...info.sample];s.names=info.files.map(n=>n+' · example');
 $('hostname').value=tool===4?'shop.example.invalid':'';$('raw').value=info.source||'';renderFiles();inspect()
};
