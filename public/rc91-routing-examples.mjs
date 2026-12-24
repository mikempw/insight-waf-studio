// Complete, fixed merge declarations. No user text enters the lab corpus.
export function routingExamples(){
 const cases=[];
 const host='http-host host equals values { shop.example.invalid }';
 const path='http-uri path starts-with values { /shop }';
 const cart='http-uri path equals values { /shop/cart }';
 const forward='forward select pool /Common/route91_shop';
 const fallback='forward select pool /Common/route91_main';
 const rule=(name,ordinal,conditions,action=forward)=>name+' { '+
  (ordinal===null?'':'ordinal '+ordinal+' ')+(conditions==null?'':'conditions { '+conditions+' } ')+
  'actions { 0 { '+action+' } } }';
 const one=body=>'0 { '+body+' }';
 const standard=rule('shop',0,one(path));
 const add=(id,{rules=standard,controls='forwarding',requires='http',strategy='first-match',
  status='',profile='http',binding=true,defaultPool=true,tcp=true}={})=>{
  const lines=[];
  for(const [i,side] of ['main','shop'].entries()){
   const root='/Common/route91_'+side,ip='192.0.2.'+(61+i);
   lines.push('ltm node '+root+'_node { address '+ip+' }',
    'ltm pool '+root+' { members { '+root+'_node:8080 { address '+ip+' } } monitor /Common/http }');
  }
  const opts=[];
  if(controls!==null)opts.push('controls { '+controls+' }');
  if(requires!==null)opts.push('requires { '+requires+' }');
  opts.push('rules { '+rules+' }');
  if(strategy!==null)opts.push('strategy /Common/'+strategy);
  if(status)opts.push('status '+status);
  lines.push('ltm policy /Common/route91_routes { '+opts.join(' ')+' }');
  const protocol=tcp?'tcp':'udp';
  const v=['destination /Common/198.51.100.96:80','ip-protocol '+protocol];
  if(defaultPool)v.push('pool /Common/route91_main');
  v.push('profiles { /Common/'+protocol+' { }'+(profile?' /Common/http { '+(profile==='http'?'':'context '+profile+' ')+'}':'')+' }');
  if(binding)v.push('policies { /Common/route91_routes { } }');
  lines.push('ltm virtual /Common/route91_vip { '+v.join(' ')+' }');
  cases.push(Object.freeze({id,text:lines.join('\n')+'\n'}));
 };
 for(const [key,condition] of [['path',path],['host',host],['both',null]]){
  const body=key==='both'?one(host)+' 1 { '+path+' }':one(condition);
  const rules=rule('shop',0,body);
  for(const [variant,extra] of [
   ['standard',{}],['implicit-order',{rules:rule('shop',null,body)}],
   ['published',{status:'published'}],['draft',{status:'draft'}],
   ['no-http',{profile:''}],['client',{profile:'clientside'}],['server',{profile:'serverside'}],
   ['both-sides',{profile:'all'}],['no-controls',{controls:null}],['no-requires',{requires:null}],
   ['no-strategy',{strategy:null}],['best',{strategy:'best-match'}],['all',{strategy:'all-match'}],
   ['unknown-strategy',{strategy:'route91_absent'}],['unattached',{binding:false}],
   ['no-default',{defaultPool:false}],['missing-target',{rules:rule('shop',0,body,forward+'_absent')}],
   ['udp',{tcp:false,profile:''}],['wrong-requires',{requires:'tcp'}],
   ['wrong-controls',{controls:'asm'}]
  ])add(key+'-'+variant,{rules,...extra});
 }
 for(const [match,field,value] of [['host','http-host host','shop.example.invalid'],['path','http-uri path','/shop'],['uri','http-uri all','/shop/cart']]){
  for(const [key,op] of [['exact','equals'],['prefix','starts-with'],['suffix','ends-with'],['contains','contains'],['negative','not equals'],
   ['sensitive','case-sensitive equals'],['insensitive','case-insensitive equals'],['unknown','route91_bad'],['default','']]){
   if(match==='host'&&key==='exact'||match==='path'&&key==='prefix')continue;
   const body=field+(op?' '+op:'')+' values { '+value+' }';
   add('match-'+match+'-'+key,{rules:rule('shop',0,one(body))});
  }
 }
 for(const [key,a,b,first,second] of [
  ['specific-first',0,1,cart,path],['prefix-first',0,1,path,cart],
  ['reversed',1,0,path,cart],['tie',1,1,path,cart],['omitted',null,null,cart,path],
  ['partial',null,1,cart,path],['gap',1,20,cart,path],['negative',-1,1,cart,path],
  ['overflow',0,4294967296,cart,path],['fallback',0,1,path,null],
  ['catch-all',0,1,null,path],['same',0,1,path,path],['host-path',0,1,host,path],
  ['path-host',0,1,path,host]
 ])add('order-'+key,{rules:rule('store',a,first&&one(first))+' '+rule('other',b,second&&one(second),fallback)});
 for(const [key,body] of [
  ['no-values','http-uri path starts-with'],['empty-values','http-uri path starts-with values { }'],
  ['missing-type','path equals values { /shop }'],['two-fields','http-host http-uri equals values { /shop }'],
  ['conflicting-ops','http-uri path equals starts-with values { /shop }'],
  ['conflicting-case','http-uri path case-sensitive case-insensitive equals values { /shop }'],
  ['paths','http-uri path starts-with values { /shop /store }'],
  ['hosts','http-host host equals values { shop.example.invalid store.example.invalid }'],
  ['host-request','http-host host request equals values { shop.example.invalid }'],
  ['path-request','http-uri path request starts-with values { /shop }'],
  ['bad-host','http-host path equals values { /shop }'],['bad-path','http-uri host equals values { shop.example.invalid }']
 ])add('fields-'+key,{rules:rule('shop',0,one(body))});
 for(const [key,rules] of [
  ['action-empty',standard.replace(one(forward),'')],['action-no-pool',rule('shop',0,one(path),'forward select')],
  ['wrong-action',rule('shop',0,one(path),'forward select route91_invalid /Common/route91_shop')],
  ['duplicate-actions',standard.replace(one(forward),one(forward)+' 1 { '+fallback+' }')],
  ['duplicate-action-id',standard.replace(one(forward),one(forward)+' '+one(fallback))],
  ['duplicate-condition-id',rule('shop',0,one(path)+' '+one(host))],
  ['request',rule('shop',0,one(path),'forward request select pool /Common/route91_shop')],
  ['no-select',rule('shop',0,one(path),'forward pool /Common/route91_shop')],
  ['reserved-name',rule('all',0,one(path))],['no-condition',rule('shop',0,null)],
  ['condition-empty',rule('shop',0,'')],['no-rules','']
 ])add('rule-'+key,{rules});
 return Object.freeze(cases);
}
