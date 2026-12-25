import {cookieprofileExamples} from './rc91-cookieprofile-examples.mjs';

// Fixed limits and alternate literal spellings. Each comparison keeps
// the application, virtual server, transport and two backend members.
export function cookielimitsExamples(){
 const rows=[];
 const template=cookieprofileExamples().find(x=>x.id==='https-hash').text.replaceAll('stick91_', 'stick91_limits_');
 function add(key,opts){
  const text=template.replace('method hash cookie-name ShopRoute','method hash '+opts);
  rows.push(Object.freeze({id:'https-limits-'+key,group:'https',label:opts,text}));
 }
 add('named','cookie-name PathRoute');
 for(const n of [255,256,1024,32767,32768,65535,65537]){
  for(const key of ['hash-offset','hash-length'])add(key+'-'+n,'cookie-name PathRoute '+key+' '+n);
 }
 add('both','cookie-name PathRoute hash-offset 65535 hash-length 65535');
 add('mirror','cookie-name PathRoute mirror enabled');
 add('invalid-name','cookie-name none mirror enabled');
 for(const length of [63,64,127,128,255,256,257])add('size-'+length,'cookie-name '+'r'.repeat(length));
 add('slash','cookie-name route/path');
 add('colon','cookie-name shop:session');
 add('dash','cookie-name route-item');
 add('leading','cookie-name PathRoute hash-length 0008');
 add('zeroes','cookie-name PathRoute hash-offset 000');
 return Object.freeze(rows);
}
