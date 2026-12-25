// Synthetic reconstruction of the isolated service. Never install on a
// connected device. The paired transactions are validated and discarded.
import {dualVectors} from './rc91-dual-vectors.mjs';
import {labBase} from './rc91-tmsh.mjs';

const pool='modify ltm pool /Common/qa_origin ';
const member=fields=>pool+'members modify { /Common/qa_backend_b:8443 { '+fields+' } }';
const priority=n=>member('priority-group '+n);

export function priorityVectors(){
 if(arguments.length)throw Error('Fixed priority service controls only');
 const vectors=dualVectors(),rows=[];
 for(const family of ['four','six'])for(const service of ['http','tls']){
  const setup=vectors.find(r=>r.id===family).commands.map(c=>c.replace(/ tag 329[01] /,' '));
  if(service==='tls')setup[7]=setup[7].replace('80 source','443 source').replace('} source-address-translation',
   '/Common/clientssl { context clientside } } persist replace-all-with { /Common/cookie { default yes } } source-address-translation');
  const add=(label,...edits)=>rows.push(Object.freeze({
   id:family+'-'+service+'-'+label,commands:Object.freeze(setup.concat(edits))
  }));
  add('setup');
  add('edit',priority(15));
  add('inverse',priority(15),priority(5));
  add('wrong',priority(15),priority(10));
  add('zero',priority(0));
  add('maximum',priority(65535));
  add('overflow',priority(65536));
  add('negative',priority(-1));
  add('wrong-port',priority(15).replace(':8443 ',':8444 '));
  add('disabled',member('priority-group 15 session user-disabled'));
  add('two',pool+'min-active-members 2');
  add('negative-min',pool+'min-active-members -1');
  add('missing-monitor',pool+'monitor /Common/qa_missing');
  add('fixed-monitor',pool+'monitor /Common/qa_missing',pool+'monitor /Common/http');
 }
 return Object.freeze(rows);
}

export function priorityBaseline(commands){
 return labBase+commands.slice(0,8).map(line=>{
  const [,obj,fields]=/^create ((?:ltm (?:node|pool|virtual)|net (?:vlan|self)) \/Common\/qa_[a-z_]+) (.+)$/.exec(line);
  return obj+' { '+fields.replace(/(profiles|members|vlans|interfaces) add \{/g,'$1 {')
   .replace('persist replace-all-with {','persist {')+' }';
 }).join('\n')+'\n';
}

export function priorityEdit(){
 if(arguments.length)throw Error('Fixed HTTP service only');
 const {commands}=priorityVectors().find(r=>r.id==='four-http-inverse');
 const request=Object.freeze({source:'198.18.77.4',destination:'198.18.77.3',port:80,
   protocol:'tcp',vlan:'/Common/qa_client',uri:'/'});
 return Object.freeze({base:priorityBaseline(commands),change:commands[8],rollback:commands[9]+'\n',request});
}
