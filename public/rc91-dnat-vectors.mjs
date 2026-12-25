// Each transaction stages its own two nodes, pool and listener.
// The isolated edit uses those same four declarations as a synthetic baseline.
import {editVectors} from './rc91-edit-vectors.mjs';

export function dnatVectors(){
 if(arguments.length)throw Error('Fixed destination translation batches only');
 const rows=[];
 for(const family of ['http','https']){
  const setup=editVectors()[0].commands.slice(0,4);
  if(family==='https')setup[3]=setup[3].replace('.101:80 ','.101:443 ')
   .replace(' } source-address',' /Common/clientssl { context clientside } } source-address');
  const vip='modify ltm virtual /Common/qa_vip ';
  const flags=(a,p)=>'translate-address '+a+' translate-port '+p;
  const enabled=flags('enabled','enabled'),disabled=flags('disabled','disabled');
  function add(name,prior,...edits){
   const start=setup.with(3,setup[3]+(prior?' '+prior:''));
   const commands=Object.freeze([...start,...edits.map(s=>vip+s)]);
   rows.push(Object.freeze({id:family+'-'+name,commands}));
  }
  for(const [label,change,undo,wrong] of [
   ['address','translate-address disabled','translate-address enabled','translate-port enabled'],
   ['port','translate-port disabled','translate-port enabled','translate-address enabled'],
   ['both',disabled,enabled,flags('enabled','disabled')]
  ]){
   add(label+'-forward',enabled,change);
   add(label+'-reverse',enabled,change,undo);
   add(label+'-wrong',enabled,change,wrong);
  }
  add('enable-forward',disabled,enabled);
  add('enable-reverse',disabled,enabled,disabled);
  add('enable-wrong',disabled,enabled,flags('disabled','enabled'));
  add('implicit-forward','',disabled);
  add('implicit-reverse','',disabled,enabled);
  add('partial-forward','translate-address enabled',disabled);
  add('separate-forward',enabled,'translate-port disabled','translate-address disabled');
  add('invalid-address',enabled,'translate-address broken');
  add('invalid-port',enabled,'translate-port broken');
  add('repair-address',enabled,'translate-address broken','translate-address enabled');
  add('repair-port',enabled,'translate-port broken','translate-port enabled');
  add('repeated-address',enabled,'translate-address disabled translate-address enabled');
  add('repeated-port',enabled,'translate-port disabled translate-port enabled');
  add('missing-pool',enabled,disabled+' pool /Common/qa_missing');
  add('restored-pool',enabled,disabled+' pool /Common/qa_missing','pool /Common/qa_origin');
 }
 return Object.freeze(rows);
}
