// Frozen projections of the 398 primary AFM reviews and the original
// 101 firewall/filter refusals. No new declarations or caller selectors.
const fwattached={
 0:[77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100],
 1:[189,191,192],
 2:[0,1,3,4,6,7,9,10,12,13,15,16,18],
 stacks:[8,10,12,14,40,42,44,46],
 variants:[6],
 followup:[6,105],
 transport:[8,10,12,14,40,42,44,46],
 contexts:[28,33,35,40,42,47,49,54,140,145,147,152,154,159,161,166],
 explicit:[4,6,20,22],
 firewall:[0,1,4,5,6,7,8,11,12,13,15,16,17,19,22,23,24,26,27,29,37,38,40,41,44,45,46,47,48,51,52,53,55,56,57,59,62,63,64,66,67,69,77,78,81,82,83,84,85,88,89,90,92,93,94,96,99,100,101,103,104,106,114,115],
 firefix:[0,1,2,3,6,7,8,9,11,13,14,15,16,17,18,19,22,23,24,25,27,29,30,31,32,33,34,35,38,39,40,41,43,45,46,47,48,49,50,51,54,55,56,57,59,61,62,63],
 fireports:[0,1,2,3,4,5,6,7,8,11,12,13,24,25,26,27,28,29,30,31,32,35,36,37,48,49,50,51,52,53,54,55,56,59,60,61,72,73,74,75,76,77,78,79,80,83,84,85],
 aclmerge:[7,9,10,11,12,14,15,16],
 filter:[0,17,34]
};
const fwother={
 1:[168,169,170,171,172,173,175,176,177,178,179,180,182,183,184,185,186,187],
 5:[135,136],
 pairs:[2,18,33,50,51,52,53,54,55,56,57,58,59,60,61],
 constraints:[2],
 variants:[27],
 followup:[27,104],
 state:[6],
 triples:[48,50,52,54,56,58],
 aclmerge:[3,4,5],
 cover1:[0,28,60,62,64,66,68,70,72,74,76,78,80,82],
 cover2:[0,32,34,36,38,40,42,44,46,48,50,52,54,228,230,232,234,236,238,240,242,244,246,248,250],
 cover3:[216,218,220,222,224,226,228,230,232,234,236,238,240,242,244,246,248,250,252],
 cover4:[0,2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62,64,66,68,70,72,74,76,78,80],
 firewall:[2,3,9,10,14,18,20,21,25,28,30,31,32,33,34,35,36,39,42,43,49,50,54,58,60,61,65,68,70,71,72,73,74,75,76,79,80,86,87,91,95,97,98,102,105,107,108,109,110,111,112,113,116],
 filter:[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50]
};
import {createHash} from 'node:crypto';

export function firewallRepeat(key,select){
 const name=key.split('-').at(-1);
 if(!/^rc88-full-(?:asm|apm)-(?:fwattached|fwother)$/.test(key))throw Error('Unknown AFM comparison');
 const attached=name==='fwattached';
 const rows=[];
 for(const [part,indices] of Object.entries(attached?fwattached:fwother)){
  const group=select(key.slice(0,-name.length)+part);
  for(const i of indices){
   const {module,text,sha256}=group[i];
   if(/['\r\0]|@EPHEMERAL@|password|credential|ldap|secret/i.test(text)||
     createHash('sha256').update(text).digest('hex')!==sha256)throw Error('Invalid AFM declaration');
   rows.push(Object.freeze({module,index:rows.length,text,sha256}));
  }
 }
 const digest=createHash('sha256').update(JSON.stringify(rows.map(r=>r.sha256))).digest('hex');
 if(digest!==(attached?'3b5a5adaff4b51dae673d8a2571dbc5265f40b08b5383df06a9b0643a234e5f6':
  '73bcbd7f0ac040a8448ff410695c51588ffe0b0934bfb74ab96d546869780e51'))throw Error('Changed AFM comparison');
 return Object.freeze(rows);
}
