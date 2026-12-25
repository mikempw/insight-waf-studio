// Fixed create, attach and delete commands. Every object belongs to one
// staged transaction. Only the net batch receives a native verdict.
export function tlsorderVectors(){
 if(arguments.length)throw Error('Fixed TLS service only');
 const rows=[];
 for(const side of ['client','server']){
  const ref=n=>'/Common/qa_'+n;
  const kind='ltm profile '+side+'-ssl ';
  const profile=n=>kind+ref('tls_'+n);
  const vip='ltm virtual '+ref('vip');
  const pool='ltm pool '+ref('origin');
  const node='ltm node '+ref('backend_a');
  const attach=n=>ref('tls_'+n)+' { context '+side+'side }';
  const start=['create '+node+' address 192.0.2.81',
   'create '+pool+' members add { '+ref('backend_a')+':8443 } monitor /Common/tcp'];
  const listener='create '+vip+' destination /Common/198.51.100.91:443 ip-protocol tcp pool '+ref('origin')+
   ' profiles add { /Common/tcp { context all } '+attach('a')+' '+attach('b')+' }';
  const parent='create '+profile('base')+' defaults-from /Common/'+side+'ssl sni-default ';
  const child=(n,name)=>'create '+profile(n)+' defaults-from '+ref('tls_base')+' server-name '+name+'.example.invalid';
  const a=child('a','shop'),b=child('b','api');
  const family=(flags,last=b+' sni-default false')=>[...start,parent+flags,a,last,listener];
  const good=family('true');
  const objects=[vip,profile('b'),profile('a'),profile('base'),pool,node];
  const undo=objects.map(n=>'delete '+n);
  const add=(key,commands)=>rows.push(Object.freeze({id:side+'-'+key,commands:Object.freeze(commands)}));
  add('standard',good);
  add('inherited',family('false sni-require true',b));
  add('missing',family('false',b));
  add('both',family('true',b));
  add('require',family('true sni-require true',b+' sni-default false sni-require false'));
  add('duplicate',family('true',child('b','shop')+' sni-default false'));
  add('last',family('false',b+' sni-default true'));
  // Freeze the candidate emitted by strict Rust separately from the
  // hand-supplied sequence, which removes both children in reverse order.
  add('generated',[...good,...[0,4,2,1,5,3].map(i=>undo[i])]);
  add('complete',[...good,...undo]);
  add('parent-first',[...good,undo[3],undo[0],undo[1],undo[2],undo[4],undo[5]]);
  add('attached',[...good,undo[1]]);
  add('parent',[...good,undo[3]]);
  add('orphan',[...good,...undo.filter((_,i)=>i!==3)]);
  add('residual',[...good,...undo.filter((_,i)=>i!==2)]);
 }
 return Object.freeze(rows);
}
