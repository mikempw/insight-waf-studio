// One temporary new-policy draft in this tab. Never serialize the workspace,
// the BIG-IP connection, DOM forms, approval tickets or replay state.
import {check,methods,templates} from './policy.mjs';
import {documentOf,object} from './document.mjs';

const key='studio.creation.v1';
export const creationSteps={basics:'Basics',protect:'Protection',review:'Review'};
function decode(text){
  const d=JSON.parse(text);
  check(object(d)&&Object.hasOwn(creationSteps,d.step)&&typeof d.name==='string'&&
    typeof d.endpoint==='string'&&d.endpoint.length<=512&&
    typeof d.target==='string'&&/^[\w-]{0,160}$/.test(d.target)&&Number.isSafeInteger(d.time),'Invalid recovery data.');
  if(d.form){
    const f=d.form;
    check(d.step==='basics'&&object(f)&&typeof f.name==='string'&&typeof f.paths==='string'&&
      Object.hasOwn(templates,f.template)&&['transparent','blocking'].includes(f.mode)&&
      Array.isArray(f.methods)&&f.methods.every(m=>methods.includes(m)),'Invalid Basics draft.');
  }
  if(d.raw){
    documentOf(d.raw);documentOf(d.original);
  }else check(d.step==='basics'&&d.form&&d.raw===''&&d.original==='','Missing policy draft.');
  return d;
}

export function creationDraft(storage=()=>window.sessionStorage){
  let data=null,warning='';
  const remove=()=>storage().removeItem(key);
  try{
    const text=storage().getItem(key);
    if(text!==null)data=decode(text);
  }catch{
    warning='Could not read this tab’s recovery data. Use an encrypted copy if you saved one.';
    try{remove()}catch{}
  }
  return {
    get current(){return data},
    get warning(){return warning},
    save({step,name,form=null,raw='',original='',endpoint='',target=''}){
      data={step,name,form,raw,original,endpoint,target,time:Date.now()};
      try{storage().setItem(key,JSON.stringify(data));warning=''}
      catch{
        // Do not offer an obsolete configuration after a failed save.
        try{remove()}catch{}
        warning='Only in memory. Keep this tab open and save an encrypted copy at Review before refreshing.';
      }
    },
    clear(){
      data=null;
      try{remove();warning=''}
      catch{warning='Could not clear this tab’s recovery data. Close this tab before leaving Studio.'}
    }
  };
}
