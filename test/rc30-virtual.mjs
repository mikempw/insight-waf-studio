import {createHash} from 'node:crypto';
import {serviceCases} from './ltm-service.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const base=serviceCases.find(c=>c.module==='service/https').text;
export const axes={
 'address-status':['yes','no'],
 'auto-lasthop':['default','enabled','disabled'],
 'cmp-enabled':['yes','no'],
 'service-down-immediate-action':['none','drop','reset'],
 'source-port':['change','preserve','preserve-strict'],
 'translate-port':['enabled','disabled']
};
const product=Object.entries(axes).reduce((rows,[key,values])=>
 rows.flatMap(row=>values.map(value=>({...row,[key]:value}))),[{}]);
export const matrix=product.map((fields,index)=>{
 const options=Object.entries(fields).flat().join(' ');
 const text=base.replace('ip-protocol tcp','ip-protocol tcp '+options);
 if(text===base||text.includes("'"))throw Error('Invalid fixture');
 return {module:'virtual/https/'+Object.values(fields).join('/'),index,text,sha256:hash(text)};
});
export const pin=hash(JSON.stringify(matrix));

// One invalid choice per axis, immediately followed by the clean original.
export const boundaries=Object.entries(axes).flatMap(([field,values],i)=>{
 const clean=matrix[i*31].text;
 const selected=values.find(v=>clean.includes(field+' '+v+' '));
 if(!selected)throw Error(field);
 const invalid=clean.replace(field+' '+selected+' ',field+' invalid ');
 return [invalid,clean].map((text,index)=>({
   module:'option/'+field+'/'+(index?selected:'invalid'),index,text,sha256:hash(text)
 }));
});
export const boundaryPin=hash(JSON.stringify(boundaries));
