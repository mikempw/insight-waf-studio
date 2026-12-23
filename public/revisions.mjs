import {changes,parse} from './document.mjs';

// The server supplies both sides of every comparison.
// Restore previews refer only to the stored ID, never a JSON copy returned by the browser.
export function revisionDialog({api,el,live,work}){
  let opened;
  function close(){opened?.close();opened=null}
  function open(source,draft){
    if(opened?.open)return;
    const dialog=el('dialog'),title=el('h2'),status=el('p'),body=el('div'),controls=el('div');
    opened=dialog;
    dialog.className='inactiveDialog revisions';
    title.id='revisionHeading';
    dialog.setAttribute('aria-labelledby',title.id);
    status.setAttribute('role','status');
    controls.className='actions';
    const action=(text,fn,primary=false)=>{
      const b=el('button',text);
      b.type='button';if(primary)b.className='primary';
      b.onclick=fn;return b;
    };
    const cancel=action('Close',()=>dialog.close());
    dialog.onclose=()=>{if(opened===dialog)opened=null;dialog.remove()};
    dialog.append(title,status,body,controls);
    document.body.append(dialog);dialog.showModal();
    const base={id:source.id,policy:source.policy};
    function reset(heading,message){
      title.textContent=heading;status.className='';status.textContent=message;
      body.replaceChildren();controls.replaceChildren(cancel);dialog.scrollTop=0;
    }
    async function run(op,input,render){
      try{
        if(live.active())throw Error('Finish replay and verify cleanup first.');
        if(draft&&work.state().doc!==draft)throw Error('Draft changed. Review the current copy.');
        const result=await api('bigip/'+op,input);
        if(dialog.open)render(result);
      }catch(e){
        if(!dialog.open)return;
        reset('Review required',e.message);
        status.className='bad';
      }
    }
    function history(save=false){
      reset('Version history',save?'Saving an encrypted checkpoint…':'Reading the inactive policy from BIG-IP…');
      run(save?'checkpoint':'history',base,r=>{
        status.textContent=r.host+' · '+r.fullPath+' · Inactive';
        body.append(el('b','Current on BIG-IP'),el('code',r.hash),
          el('p','Device writes are disabled. Checkpoints stay on this Studio server.'));
        if(!r.versions.length)body.append(el('p','No versions saved yet.'));
        for(const v of r.versions){
          const row=el('div');row.className='versionRow';
          const same=r.hash===v.hash;
          row.append(el('b',v.reason),el('p',new Date(v.time).toLocaleString()+' · '+v.actor),el('code',v.hash.slice(0,16)),
            same?el('p','Matches current policy'):action('Preview restore',()=>preview({...base,version:v.id})));
          body.append(row);
        }
        if(!r.versions.some(v=>v.hash===r.hash))controls.append(action('Save current version',()=>history(true),true));
      });
    }
    function preview(input){
      reset(input.version?'Review restore':'Review inactive update','Checking the device, original policy and attachments…');
      run('update-preview',input,plan=>{
        status.textContent=plan.host+' · '+plan.fullPath+' · TMOS '+plan.target.version+' build '+plan.target.build;
        const before=parse(plan.before).policy,after=parse(plan.preview).policy;
        const diff=changes(before,after);
        if(!diff.length||diff.length!==plan.count)throw Error('Could not verify all differences.');
        body.append(el('b',diff.length+' field '+(diff.length===1?'change':'changes')),
          el('p','Current → '+(plan.restore?'Saved version':'Draft')+' · Inactive · No virtual servers'));
        const rows=el('div');rows.className='revisionDiff';
        const value=v=>v===undefined?'(absent)':JSON.stringify(v);
        for(const d of diff){
          const row=el('div');
          let item=before;
          const path=d.path.map(part=>{
            item=item?.[part];
            return typeof part==='number'&&typeof item?.name==='string'?part+' ('+item.name+')':String(part);
          });
          row.append(el('b',d.change+' · '+path.join(' / ')),
            el('pre',value(d.before)+' → '+value(d.after)));
          rows.append(row);
        }
        body.append(rows);
        for(const [label,hash,raw] of [['Current JSON',plan.previous,plan.before],['Proposed JSON',plan.hash,plan.preview]]){
          const details=el('details');
          details.append(el('summary',label),el('code',hash),el('pre',raw));body.append(details);
        }
        body.append(el('p',plan.writeHold));
        if(plan.restore)controls.append(action('Back to history',()=>history()));
      });
    }
    if(draft)preview({...base,original:source.original,raw:draft.raw});
    else history();
  }
  return {open,close};
}
