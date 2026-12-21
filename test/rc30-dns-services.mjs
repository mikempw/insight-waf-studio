import {createHash} from 'node:crypto';

// Fixed declarations for verify-merge only. Every reference belongs to a
// reserved test object or an appliance-supplied parent monitor.
const sha=s=>createHash('sha256').update(s).digest('hex');
const rows=[];
function add(module,lines){
 const text=lines.join('\n')+'\n';
 const sha256=sha(text);
 if(text.includes("'")||rows.some(x=>x.sha256===sha256||x.module===module))throw Error(module);
 rows.push(Object.freeze({module,index:rows.length,text,sha256}));
}
export const types=['a','aaaa','cname','mx','naptr','srv'];
for(const type of types){
 const wide=mode=>'gtm wideip '+type+' /Common/site.example.invalid { pool-lb-mode '+mode+' pools { /Common/qa_east { order 0 ratio 2 } /Common/qa_west { order 1 ratio 1 } } }';
 const pool=(site,ttl)=>'gtm pool '+type+' /Common/qa_'+site+' { ttl '+ttl+' }';
 for(const mode of ['round-robin','global-availability','ratio']){
   for(const ttl of [30,300]){
     add(['gtm',type,mode,ttl].join('/'),[pool('east',ttl),pool('west',ttl),wide(mode)]);
   }
 }
 add('gtm/'+type+'/missing-west',[pool('east',30),wide('round-robin')]);
}
for(const [type,addr] of [['a','192.0.2.60'],['aaaa','2001:db8::60']]){
 add('gtm/'+type+'/fallback',[
  'gtm pool '+type+' /Common/qa_fixed { load-balancing-mode fallback-ip fallback-ip '+addr+' }',
  'gtm wideip '+type+' /Common/fixed.example.invalid { pools { /Common/qa_fixed { order 0 } } }'
 ]);
}
for(const type of ['tcp','http','https'])for(const interval of [5,10]){
 add('gtm/monitor/'+type+'/'+interval,[
   'gtm monitor '+type+' /Common/qa_probe { defaults-from /Common/'+type+' interval '+interval+' timeout '+(interval*3+1)+' }'
 ]);
}
const site='gtm datacenter /Common/qa_dc { description qa }';
const link='gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }';
add('gtm/link/missing-dc',[link]);
add('gtm/link/complete',[site,link]);
export const dnsMatrix=Object.freeze(rows);
export const dnsMatrixPin=sha(JSON.stringify(rows));

// The correction must preserve the original Wide IP, selection method,
// ordering, ratio and TTL. Only its missing prerequisite may be supplied.
export const controls=Object.freeze(dnsMatrix.flatMap(({module,index})=>{
 if(module.endsWith('/missing-west')){
   const target=module.replace('/missing-west','/round-robin/30');
   const type=module.split('/')[1].toUpperCase();
   return [{bad:index,good:dnsMatrix.findIndex(c=>c.module===target),
     reason:'Declare the west '+type+' pool before referencing it from the '+type+' Wide IP.'}];
 }
 if(module==='gtm/link/missing-dc')return [{bad:index,good:index+1,
   reason:'Declare the referenced datacenter before the GTM link.'}];
 return [];
}).map(c=>Object.freeze(c)));
