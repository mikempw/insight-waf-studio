// Compare redacted observations from one enrolled original VE. The caller
// must bind each capture to that device and boot. A matching raw observation
// corroborates a complete reading only when both refer to the same boot.
// The result carries no digests, identities, device text or authorization.
import {original107Rows} from './original107-diagnostic.mjs';
import {isProxy} from 'node:util/types';

const check=ok=>{if(!ok)throw Error('ORIGINAL_107_COMPARISON')};
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function fields(value,keys){
 check(value&&!isProxy(value)&&Object.getPrototypeOf(value)===Object.prototype&&Reflect.ownKeys(value).length===keys.length);
 for(const key of keys){
  const field=Object.getOwnPropertyDescriptor(value,key);
  check(field?.enumerable&&Object.hasOwn(field,'value'));
 }
}
function read(sample){
 check(sample&&!isProxy(sample));
 const full=Object.hasOwn(sample,'rows');
 fields(sample,full?['boot','rows']:['boot','running']);
 check(hex(sample.boot));
 if(full){
  fields(sample.rows,original107Rows);
  check(original107Rows.every(key=>hex(sample.rows[key])));
 }else check(hex(sample.running));
 return {boot:sample.boot,rows:full?sample.rows:undefined,raw:full?sample.rows.raw:sample.running};
}
function differences(a,b){
 return original107Rows.filter(key=>a[key]!==b[key]);
}
function summarize(series){
 check(Array.isArray(series)&&!isProxy(series)&&Object.getPrototypeOf(series)===Array.prototype&&
  series.length>=1&&series.length<=8&&Reflect.ownKeys(series).length===series.length+1);
 const captures=[];
 for(let i=0;i<series.length;i++){
  const field=Object.getOwnPropertyDescriptor(series,i);
  check(field&&Object.hasOwn(field,'value'));
  captures.push(read(field.value));
 }
 const last=captures.at(-1),previous=captures.at(-2);
 const rows=last.rows??previous?.rows;
 const startupRows=new Set();
 let firstRows;
 for(const point of captures){
  if(point.raw!==last.raw)startupRows.add('raw');
  if(point.rows){
   firstRows??=point.rows;
   for(const key of differences(firstRows,point.rows))startupRows.add(key);
  }
 }
 const changedBoot=captures.some(point=>point.boot!==last.boot);
 const variation=changedBoot||startupRows.size!==0;
 let stability='INSUFFICIENT';
 if(previous){
  if(previous.boot!==last.boot||previous.raw!==last.raw||
      (previous.rows&&last.rows&&differences(previous.rows,last.rows).length))stability='UNSTABLE';
  else if(rows&&series.at(-2)!==series.at(-1)&&(!last.rows||last.rows!==previous.rows))stability='STABLE';
 }
 const startup=variation?'UNSTABLE':stability;
 return {rows,report:{stability,startup,startupRows:original107Rows.filter(key=>startupRows.has(key))}};
}

// Earlier samples remain in the startup summary. Only the final two can
// substantiate a settled reading, including a raw/full or full/raw pair.
export function compareOriginal107(before,after){
 try{
  check(arguments.length===2);
  const a=summarize(before),b=summarize(after);
  const states=[a.report.stability,b.report.stability];
  let classification='INSUFFICIENT',changedRows=[];
  if(states.includes('UNSTABLE'))classification='UNSTABLE';
  else if(states.every(state=>state==='STABLE')){
   changedRows=differences(a.rows,b.rows);
   classification='UNRELATED_OR_UNCERTAIN_DRIFT';
   if(!changedRows.length)classification='SAME';
   else if(changedRows.length===2&&changedRows.includes('raw')&&changedRows.includes('sslKeys')&&
     [a.rows,b.rows].every(rows=>rows.raw!==rows.sslMasked&&rows.sslKeys!==rows.sslKeyMetadata))
    classification='PROTECTED_FIELDS_ONLY';
  }
  return {classification,changedRows,before:a.report,after:b.report};
 }catch{throw Error('ORIGINAL_107_COMPARISON')}
}
