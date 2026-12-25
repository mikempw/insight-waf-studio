// Synthetic service. No private material or customer certificates.
export function sniExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 const ref=s=>'/Common/sni91_'+s;
 const on='sni-default true',off='sni-default false',must='sni-require true';
 const shop='server-name shop.example.invalid',api='server-name api.example.invalid';
 const a=shop+' '+on,b=api+' '+off;
 for(const group of ['client','server','bridge']){
  function add(key,label,first=a,second=b,opts={}){
   const lines=[],profiles=['/Common/tcp { }','/Common/http { }'];
   lines.push('ltm node '+ref('node')+' { address 192.0.2.184 }');
   lines.push('ltm pool '+ref('pool')+' { members { '+ref('node')+':8443 { } } monitor /Common/tcp }');
   for(const side of ['client','server']){
    const stock='/Common/'+side+'ssl',context=side+'side';
    if(group!=='bridge'&&side!==group){
     if(side==='client')profiles.push(stock+' { context clientside }');
     continue;
    }
    const name=id=>ref(side+'_'+id);
    const define=(id,body,parent=stock)=>{
     lines.push('ltm profile '+side+'-ssl '+name(id)+' { defaults-from '+parent+(body?' '+body:'')+' }');
    };
    if(opts.parent)define('parent',opts.parent);
    for(const [id,body] of [['a',first],['b',second],['c',opts.third]]){
     if(body===undefined||body===null)continue;
     if(id!=='b'||!opts.missing)define(id,body,opts.parent?name('parent'):stock);
     if(id==='b'&&opts.detached)continue;
     const scope=opts.context==='opposite'?(side==='client'?'serverside':'clientside'):opts.context??context;
     profiles.push(name(id)+(scope?' { context '+scope+' }':' { }'));
    }
    if(opts.stock)profiles.push(stock+' { context '+context+' }');
   }
   const extra=opts.use?' serverssl-use-sni '+opts.use:'';
   const vip='ltm virtual '+ref('vip')+' { destination /Common/198.51.100.184:443 ip-protocol tcp pool '+ref('pool')+
    ' profiles { '+profiles.join(' ')+' }'+extra+' source-address-translation { type automap } }';
   if(opts.late)lines.unshift(vip);else lines.push(vip);
   rows.push(Object.freeze({id:group+'-'+key,group,label,text:lines.join('\n')+'\n'}));
  }
  add('standard','One default and two distinct names');
  add('single','One named profile without a default',shop,null);
  add('empty','One profile with inherited settings','',null);
  add('implicit','Two named profiles without explicit defaults',shop,api);
  add('neither','Two defaults explicitly disabled',shop+' '+off,b);
  add('both','Two explicit defaults',a,api+' '+on);
  add('last','Second profile is the default',shop+' '+off,api+' '+on);
  add('require','Require names on both profiles without a default',shop+' '+must,api+' '+must);
  add('mixed','Require a name on the first profile only',shop+' '+must,api);
  add('require-first','Only the default requires a name',a+' '+must,b);
  add('require-last','Only the other profile requires a name',a,b+' '+must);
  add('require-all','Require names on both with a default',a+' '+must,b+' '+must);
  add('same','Repeat the exact name',a,shop+' '+off);
  add('case','Change only letter case',a,'server-name SHOP.example.invalid '+off);
  add('dot','Add a trailing dot',a,shop+'. '+off);
  add('unnamed','Leave the second name unset',a,off);
  add('anonymous','Leave both names unset',on,off);
  add('none','Set the second name to none',a,'server-name none '+off);
  add('wildcard','Wildcard and exact name','server-name *.example.invalid '+on,b);
  add('stock','Add the built-in profile',a,b,{stock:true});
  add('detached','Detach a second default',a,api+' '+on,{detached:true});
  add('missing','Reference an absent second profile',a,b,{missing:true});
  add('late','Declare the listener before its dependencies',a,b,{late:true});
  add('inherit','Inherit a default twice',shop,api,{parent:on});
  add('override','Override one inherited default',shop,b,{parent:on});
  add('shared','Inherit the same name twice',on,off,{parent:shop});
  add('third','Attach a third distinct name',a,b,{third:'server-name site.example.invalid '+off});
  add('all','Use both contexts explicitly',a,b,{context:'all'});
  add('auto','Leave contexts implicit',a,b,{context:''});
  add('swapped','Reverse the TLS contexts',a,b,{context:'opposite'});
  add('forward','Enable server-side SNI selection',a,b,{use:'enabled'});
  add('disable','Disable server-side SNI selection',a,b,{use:'disabled'});
 }
 return Object.freeze(rows);
}

// Both declarations still have to match the recorded pair in serviceComparison.
export function sniPair(text){
 const rows=sniExamples(),source=rows.find(r=>r.text===text);
 if(!source)return null;
 const {group,id}=source,key=id.slice(group.length+1);
 if(group==='server'&&['same','case','anonymous','shared'].includes(key))return null;
 const advice={
  implicit:'Designate one default profile on this connection.',
  neither:'Designate one default profile on this connection.',
  both:'Keep exactly one default on each side of the listener.',
  inherit:'Override the default on one child so that only one profile inherits it.',
  shared:'Give each client profile a distinct server name and check the default inherited from its parent.',
  same:'Use distinct server names for the client profiles.',
  case:'Use names that differ by more than letter case.',
  anonymous:'Give the client profiles distinct server names.',
  dot:'Remove the trailing dot and compare the name without it.',
  missing:'Declare the missing SSL profile before attaching it.',
  swapped:'Use clientside for Client SSL and serverside for Server SSL.'
 };
 const require=['require','mixed','require-last','require-all'].includes(key);
 const reason=require?'Require SNI only on the designated default. Review the effect on clients without a name.':advice[key];
 if(!reason)return null;
 const suffix=require?'require-first':['inherit','shared'].includes(key)?'override':'standard';
 return [reason,rows.find(r=>r.id===group+'-'+suffix).text];
}
