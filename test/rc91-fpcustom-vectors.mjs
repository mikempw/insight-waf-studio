// Hold out names, IPv4 ranges, ports and pool monitor choices. Test the
// edited draft and the explicit settings separately in their original order.
export function fpcustomVectors(){
 if(arguments.length)throw Error('Fixed custom service comparisons only');
 const rows=[];
 for(const [key,addr,vip,port,backend,monitor] of [
  ['shop','192.0.2.216','198.51.100.220',8443,9443,''],
  ['reports','203.0.113.57','192.0.2.62',4443,8080,' monitor /Common/tcp']
 ]){
  const name='/Common/qa_'+key;
  const node='create ltm node '+name+'_api address '+addr;
  const pool='create ltm pool '+name+'_origins members add { '+name+'_api:'+backend+' }'+monitor;
  const prefix='create ltm virtual '+name+'_https destination /Common/'+vip+':'+port+
    ' ip-protocol tcp pool '+name+'_origins profiles add { ';
  const end=' } source-address-translation { type automap }';
  const settings={t:'tcp { context all }',h:'http { context all }',
   c:'clientssl { context clientside }',s:'serverssl { context serverside }'};
  for(const [order,bare] of [['tchs','t'],['shct','h'],['sthc','th'],['ctsh','t'],['scht','th'],['htsc','h']]){
   for(const kind of ['implicit','explicit']){
    const body=[...order].map(k=>'/Common/'+(kind==='implicit'&&bare.includes(k)?
      settings[k].split(' ')[0]:settings[k])).join(' ');
    const commands=Object.freeze([node,pool,prefix+body+end]);
    rows.push(Object.freeze({id:[key,order,kind].join('-'),commands}));
   }
  }
 }
 return Object.freeze(rows);
}
