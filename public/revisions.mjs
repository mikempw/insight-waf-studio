import {changes,parse} from './document.mjs';

// The server supplies both sides of every comparison and the one-use approval.
// Restores refer only to the stored ID, never a JSON copy returned by the browser.
export function revisionDialog({api,el,live,work,done}){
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
      const write=op==='update-inactive';
      if(write){cancel.disabled=true;dialog.oncancel=e=>e.preventDefault()}
      try{
        if(live.active())throw Error('Finish replay and verify cleanup first.');
        if(draft&&work.state().doc!==draft)throw Error('Draft changed. Review the current copy.');
        const result=await api('bigip/'+op,input);
        if(write)dialog.oncancel=null;
        if(dialog.open)render(result);
      }catch(e){
        if(!dialog.open)return;
        dialog.oncancel=null;
        reset(write?'Update needs review':'Review required',e.message+(write?' Inspect the current policy and BIG-IP tasks before retrying.':''));
        status.className='bad';
      }finally{cancel.disabled=false}
    }
    function history(save=false){
      reset('Version history',save?'Saving an encrypted checkpoint…':'Reading the inactive policy from BIG-IP…');
      run(save?'checkpoint':'history',base,r=>{
        status.textContent=r.host+' · '+r.fullPath+' · Inactive';
        body.append(el('b','Current on BIG-IP'),el('code',r.hash),
          el('p','Studio saves the previous configuration before each update or restore. Checkpoints stay on this Studio server.'));
        if(!r.versions.length)body.append(el('p','No versions saved yet.'));
        for(const v of r.versions){
          const row=el('div');row.className='versionRow';
          const same=r.hash===v.hash;
          row.append(el('b',v.reason),el('p',new Date(v.time).toLocaleString()+' · '+v.actor),el('code',v.hash.slice(0,16)),
            same?el('p','Matches current policy'):action('Compare and restore',()=>preview({...base,version:v.id})));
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
        body.append(el('p','This replaces the existing inactive configuration. Studio saves a version first. Approval expires in five minutes.'));
        const label=el('label','Type '+plan.name+' to confirm'),confirm=el('input');
        confirm.autocomplete='off';confirm.spellcheck=false;label.append(confirm);body.append(label);
        const submit=action(plan.restore?'Restore inactive policy':'Update inactive policy',()=>{
          if(confirm.value!==plan.name||submit.disabled)return;
          submit.disabled=true;
          reset('Verifying inactive policy','Saving the current version, importing and checking a fresh export. Keep this window open.');
          run('update-inactive',{...input,ticket:plan.ticket,confirm:confirm.value},result=>{
            if(!result.verified){
              reset('Update needs review',result.message);status.className='bad';return;
            }
            reset(plan.restore?'Restore verified':'Update verified',result.fullPath+' is inactive with no virtual servers. The previous configuration is in Version history.');
            status.className='verified';
            controls.replaceChildren(action('View policies',()=>{dialog.close();done(result)},true));
            cancel.onclick=()=>{dialog.close();done(result)};
            dialog.oncancel=e=>{e.preventDefault();cancel.click()};
          });
        },true);
        submit.disabled=true;
        confirm.oninput=()=>{submit.disabled=confirm.value!==plan.name};
        if(plan.restore)controls.append(action('Back to history',()=>history()));
        controls.append(submit);
      });
    }
    if(draft)preview({...base,original:source.original,raw:draft.raw});
    else history();
  }
  return {open,close};
}
