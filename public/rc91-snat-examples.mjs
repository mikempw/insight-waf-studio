// Keep the listener, backend, persistence and policy attachments identical
// across a group. The only changes are to source translation and its pool.
import {persistenceExamples} from './rc91-persistence-examples.mjs';

export function snatExamples(){
 const out=[],parents=persistenceExamples();
 const name='/Common/snat91_egress',other='/Common/snat91_missing';
 const route='192.0.2.25',second='192.0.2.26',v6='2001:db8:2::25';
 const pair=route+' '+second;
 const ref='type snat pool '+name;
 for(const group of ['http','tcp','https','waf','access','combined']){
  const base=parents.find(row=>row.id===group+(group==='tcp'?'-source':'-fallback')).text
   .replaceAll('/Common/stick91_','/Common/snat91_').replace('198.51.100.99:','198.51.100.100:');
  const add=(key,label,mode,members,late=false)=>{
   const change=base.replace(' source-address-translation { type automap }',mode===null?'':' source-address-translation { '+mode+' }');
   const index=change.indexOf('ltm virtual ');
   const pool=members===undefined?'':'ltm snatpool '+name+' { '+(members===null?'':'members { '+members+' } ')+'}\n';
   const text=late?change+pool:change.slice(0,index)+pool+change.slice(index);
   out.push(Object.freeze({id:group+'-'+key,group,label,text}));
  };
  add('pool','Two translation addresses',ref,pair);
  add('automap','Automap','type automap');
  add('none','Preserve the client address','type none');
  add('omitted','No translation setting',null);
  add('single','One translation address',ref,route);
  add('late','Declare the pool after the listener',ref,pair,true);
  add('missing','Missing translation pool','type snat pool '+other,pair);
  add('no-pool','SNAT without a pool','type snat');
  add('pool-only','Pool without a translation type','pool '+name,pair);
  add('auto-pool','Automap with a pool','type automap pool '+name,pair);
  add('none-pool','No translation with a pool','type none pool '+name,pair);
  add('empty','Pool without members',ref,null);
  add('duplicate','Identical addresses',ref,route+' '+route);
  add('domain','Same address with explicit route domain zero',ref,route+' '+route+'%0');
  add('ipv6','IPv6 address for the IPv4 service',ref,v6);
  add('mixed','IPv4 and IPv6 addresses',ref,route+' '+v6);
  add('unknown-domain','Address in a missing route domain',ref,route+'%777');
  add('invalid','Address outside the IPv4 range',ref,'192.0.2.999');
 }
 return Object.freeze(out);
}
