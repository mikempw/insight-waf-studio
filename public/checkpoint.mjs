import {check} from './policy.mjs';
import {bytes,limit} from './document.mjs';
const utf8=new TextEncoder();
const aad=utf8.encode('Insight WAF Studio · encrypted policy pair · v1');
const magic=utf8.encode('IWAF1');
async function key(password,salt){
  check(crypto.subtle,'Open Studio on localhost to use encrypted snapshots.');
  check(password.length>=14&&password.length<=256,'Use a passphrase of 14–256 characters.');
  const material=await crypto.subtle.importKey('raw',utf8.encode(password),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},material,
    {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
export async function seal(original,current,password){
  check([original,current].every(x=>bytes(x)<=limit),'Document too large.');
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
  const data=utf8.encode(original+'\0'+current);
  try{
    const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},await key(password,salt),data);
    return new Blob([magic,salt,iv,ct],{type:'application/octet-stream'});
  }finally{data.fill(0)}
}
export async function unseal(blob,password){
  check(blob.size<2*limit+100,'Invalid snapshot size.');
  const data=new Uint8Array(await blob.arrayBuffer());
  check(magic.every((x,i)=>data[i]===x),'Select a Studio encrypted snapshot.');
  const k=await key(password,data.slice(5,21));
  let clear;
  try{
    clear=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(21,33),additionalData:aad},k,data.subarray(33)));
    const pair=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(clear).split('\0');
    check(pair.length===2,'Invalid policy pair.');
    return pair;
  }catch{throw Error('Check the passphrase and snapshot integrity.')}
  finally{clear?.fill(0)}
}

// Store one encrypted policy pair per browser origin. Keys never enter IndexedDB.
export async function localDraft(action,data){
  check(globalThis.indexedDB,'Browser storage is unavailable. Download an encrypted copy instead.');
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open('studio-private',1);
    req.onupgradeneeded=()=>req.result.createObjectStore('drafts');
    req.onerror=()=>reject(req.error);
    req.onsuccess=()=>{
      const db=req.result;
      try{
        const tx=db.transaction('drafts',['save','remove'].includes(action)?'readwrite':'readonly');
        const table=tx.objectStore('drafts');
        const op=action==='save'?table.put(data,'pair'):action==='remove'?table.delete('pair'):
          action==='exists'?table.count('pair'):table.get('pair');
        tx.oncomplete=()=>resolve(op.result);
        tx.onabort=()=>reject(tx.error||Error('Draft storage failed.'));
      }catch(e){reject(e)}
      finally{db.close()}
    };
  });
}
