// Distinct HTTPS service. Check how the device parses alternate TMSH
// values before treating any as equivalent to the canonical settings.
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';

export function dnatwordsVectors(){
 if(arguments.length)throw Error('Only fixed listener syntax controls');
 const setup=dnatVectors().find(r=>r.id==='https-address-forward').commands.slice(0,4)
  .map(s=>s.replaceAll('qa_backend_','qa_image_').replaceAll('qa_origin','qa_assets')
   .replaceAll('qa_vip','qa_store').replace('198.51.100.101:443','203.0.113.54:9443')
   .replaceAll(':8080',':9080').replaceAll('192.0.2.8','198.51.100.6'));
 const rows=[];
 for(const field of ['address','port']){
  for(const [key,word] of Object.entries({
   on:'enabled',off:'disabled',upper:'ENABLED',title:'Disabled',enable:'enable',disable:'disable',
   short:'dis',no:'no',yes:'yes',truth:'true',falsehood:'false',one:'1',zero:'0',invalid:'invalid',clear:'none'
  })){
   const change='modify ltm virtual /Common/qa_store translate-'+field+' '+word;
   rows.push(Object.freeze({id:'assets-'+field+'-'+key,commands:Object.freeze([...setup,change])}));
  }
 }
 return Object.freeze(rows);
}
