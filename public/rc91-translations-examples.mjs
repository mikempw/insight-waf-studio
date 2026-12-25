// Compare object names and literal address membership on the same service.
import {snatExamples} from './rc91-snat-examples.mjs';
export function translationsExamples(){
 const rows=[],parents=snatExamples();
 const prefix='/Common/snat91_',a=prefix+'client',b=prefix+'second';
 const ip='192.0.2.25',other='192.0.2.26';
 const translation=(name,address,extra='')=>'ltm snat-translation '+name+' { address '+address+(extra?' '+extra:'')+' }';
 const first=translation(a,ip),second=translation(b,other);
 for(const group of ['http','https']){
  const template=parents.find(row=>row.id===group+'-pool').text;
  function add(key,label,definitions,members,late=false){
   const base=template.replace(ip+' '+other,members);
   const index=base.indexOf(late?'ltm virtual ':'ltm snatpool ');
   const text=base.slice(0,index)+definitions.join('\n')+'\n'+base.slice(index);
   rows.push(Object.freeze({id:group+'-'+key,group,label,text}));
  }
  add('named','Named address',[first],a);
  add('named-pair','Two named addresses',[first,second],a+' '+b);
  add('named-late','Define the translation after its pool',[first],a,true);
  add('named-missing','Unknown named member',[first],prefix+'missing');
  add('named-duplicate','Repeated member name',[first],a+' '+a);
  add('named-literal','One name and its literal address',[first],a+' '+ip);
  add('named-other','Named member with a second literal address',[first],a+' '+other);
  add('named-shared','Two names for one address',[first,translation(b,ip)],a+' '+b);
  add('named-disabled','Disabled named translation',[translation(a,ip,'disabled')],a);
  add('named-enabled','Enabled named translation',[translation(a,ip,'enabled')],a);
  add('named-timeout','Explicit TCP idle timeout',[translation(a,ip,'tcp-idle-timeout 300')],a);
  add('named-indefinite','Indefinite TCP idle timeout',[translation(a,ip,'tcp-idle-timeout indefinite')],a);
  add('named-negative','Negative TCP idle timeout',[translation(a,ip,'tcp-idle-timeout -1')],a);
  add('named-invalid','Malformed translation address',[translation(a,'192.0.2.999')],a);
  add('named-domain','Unconfigured translation route domain',[translation(a,ip+'%777')],a);
  add('named-v6','IPv6 named address',[translation(a,'2001:db8:2::25')],a);
  add('named-arp','ARP disabled on a named translation',[translation(a,ip,'arp disabled')],a);
  add('literal-reference','Pool uses only the matching literal address',[first],ip);
  add('path-literal','Address path and bare member',['ltm snat-translation /Common/'+ip+' { tcp-idle-timeout 300 }'],ip);
  add('path-reference','Address path and absolute member',['ltm snat-translation /Common/'+ip+' { tcp-idle-timeout 300 }'],'/Common/'+ip);
 }
 return Object.freeze(rows);
}
