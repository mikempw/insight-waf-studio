// Bound the decoded stream before passing raw TAR bytes to the Rust worker.
$('archive').onchange=async e=>{
 const f=e.target.files[0];e.target.value='';if(!f)return;
 if((loaded||editor.value||undo.value)&&!confirm('Replace the current configuration and proposal with this archive?'))return;
 $('clear').click();const ticket=++revision;reading=true;toggles();
 $('meta').textContent='Reading archive locally…';
 const reject=msg=>{if(ticket!==revision)return;reading=false;$('meta').textContent='No configuration imported.';$('notice').textContent=msg;toggles()};
 try{
  const cap=134217728;
  if(!f.size||f.size>cap)throw Error();
  const m=new Uint8Array(await f.slice(0,2).arrayBuffer());
  let stream=f.stream();
  if(m[0]===31&&m[1]===139)stream=stream.pipeThrough(new DecompressionStream('gzip'));
  const reader=stream.getReader(),chunks=[];let n=0;
  for(;;){
   const x=await reader.read();if(x.done)break;
   n+=x.value.byteLength;if(n>cap||ticket!==revision){await reader.cancel();throw Error()}chunks.push(x.value)
  }
  if(ticket!==revision)return;
  const data=new Uint8Array(n);let offset=0;for(const chunk of chunks){data.set(chunk,offset);offset+=chunk.length}chunks.length=0;
  const w=worker=new Worker(workerURL);
  w.onerror=()=>{w.terminate();if(worker===w)worker=null;reject('Archive processing failed.')};
  w.onmessage=({data:r})=>{
   w.terminate();if(worker===w)worker=null;if(ticket!==revision)return;
   if(r.status!=='LOADED'){reject(r.findings?.[0]?.message||r.error||'Unable to import archive.');return}
   reading=false;attach(r.network,r.network?'Network from UCS':'');
   setBase(r.base,f.name,()=>{
    $('archiveSummary').textContent=r.files.length+' configuration files · '+r.partitions.length+' partitions · '+r.ignored_entries+' other archive entries ignored';
    $('archiveFiles').replaceChildren(...r.files.map(x=>el('div',x.path+' · '+x.objects+' objects')));
    $('archiveInfo').hidden=false
   })
  };
  w.postMessage({mode:12,base:data,change:'',network:'',target:''},[data.buffer])
 }catch{reject('Use an unencrypted tar or gzip UCS up to 128 MiB expanded. Gzip needs browser decompression support.')}
};
