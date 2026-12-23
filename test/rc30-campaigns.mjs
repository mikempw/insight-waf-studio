import {controls as firewall} from './rc30-firewall-services.mjs';
import {controls as afm} from './rc30-afm-services.mjs';
import {controls as bound} from './rc30-bound-services.mjs';
import {readFileSync} from 'node:fs';
import {selectCases} from './ve-corpus.mjs';
import {controls as dns} from './rc30-dns-services.mjs';
import {controls as combined} from './rc30-combined-services.mjs';
import {controls as asm} from './rc30-asm-services.mjs';

export const campaigns=[
 ['rc32-ltm','rc32-ltm',[]],
 ['rc33-dns','rc33-dns',[]],
 ['rc34-asm','rc34-asm',[]],
 ['rc35-afm','rc35-afm',[]],
 ['rc36-cross','rc36-cross',[]],
 ['rc38-apm','rc38-apm',[]],

 ['rc30-ltm-services','virtual-ltm',[]],
 ['rc30-dns-services','dns-services',dns],
 ['rc30-combined-services','combined',combined],
 ['rc30-asm-services','asm-services',asm],
 ['rc30-dns-retests','dns-retests',[]],
 ['rc30-combined-retests','combined-retests',[]],
 ['rc30-bound-services','bound-services',bound],
 ['rc30-bound-retests','bound-retests',[]],
 ['rc30-afm-services','afm-services',afm],
 ['rc30-afm-retests','afm-retests',[]],
 ['rc30-firewall-services','firewall-services',firewall],
 ['rc30-firewall-retests','firewall-retests',[]],
 ['rc30-asm-retests','asm-retests',[]]
];

export function expandedCases(){
 return campaigns.flatMap(([,scope])=>selectCases(scope));
}

export function campaignRows(validate){
 const links=[];
 const rows=campaigns.flatMap(([suite,scope,controls])=>{
   const data=JSON.parse(readFileSync(new URL(suite+'.json',import.meta.url),'utf8'));
   validate(data,scope);
   const inputs=selectCases(scope);
   const captures=data.rows.map((row,i)=>({...row,suite,text:inputs[i].text,
     version:data.version,build:data.build,provisioned:data.provisioned}));
   for(const [i,row] of captures.entries()){
     if(row.status==='ACCEPTED')continue;
     const choices=controls.filter(c=>c.bad===i);
     if(choices.length!==1)throw Error('Missing correction for '+suite+' #'+i);
     const {good,reason}=choices[0];
     const target=captures[good];
     if(!reason||target?.status!=='ACCEPTED'||target.sha256===row.sha256)
       throw Error('Unverified correction for '+suite+' #'+i);
     links.push({suite,i,target,reason,good});
   }
   return captures;
 });
 for(const link of links){
   const batch=link.suite.replace('-services','-retests');
   const retests=rows.filter(row=>row.suite===batch);
   const target=link.target;
   const index=retests.findIndex(row=>row.sha256===target.sha256&&row.status==='ACCEPTED'
     &&row.version===target.version&&row.build===target.build
     &&[...row.provisioned].sort().join(',')===[...target.provisioned].sort().join(','));
   if(index<0)throw Error('No successful appliance retest for '+link.suite+' #'+link.i);
   link.evidence=batch+' #'+index;
 }
 return {rows,links};
}
