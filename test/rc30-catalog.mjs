import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';

// Only retain help topics, field names and simple enumerations. Help text
// describes candidate inputs. It cannot establish license or MCPD acceptance.
export function parseTopics(output){
 const lines=output.trimEnd().split('\n');
 if(lines.pop()!=='UNCHANGED')throw Error('Incomplete discovery');
 const topics=Object.create(null);
 let fields;
 for(const line of lines){
   if(line.startsWith('@@')){
     const path=line.slice(2);
     if(!/^[a-zA-Z0-9_-]+( [a-zA-Z0-9_-]+)+$/.test(path)||Object.hasOwn(topics,path))throw Error('Invalid topic '+path);
     fields=topics[path]=Object.create(null);
     continue;
   }
   if(!fields)throw Error('Missing topic');
   const match=/^([a-z][a-z0-9-]*)(?:\s+(.*))?$/.exec(line.trim());
   if(!match)continue;
   const [,key,spec='']=match;
   const values=/^\[\s*[a-z0-9-]+(?:\s*\|\s*[a-z0-9-]+)+\s*\]$/.test(spec)
     ?spec.slice(1,-1).split('|').map(v=>v.trim()):[];
   if(!Object.hasOwn(fields,key)||values.length)fields[key]=values;
 }
 if(!topics['ltm virtual']?.['source-port']?.includes('preserve')||!topics['ltm pool']||!topics['ltm node'])throw Error('Missing LTM help');
 return {result:'INSPECTED',unchanged:true,proposalVerified:false,version:'17.5.1.6',build:'0.0.25',topics};
}

export function discover(args){
 const input=['../offline/src/probe.sh','rc30-help.sh'].map(p=>readFileSync(new URL(p,import.meta.url),'utf8').replaceAll('\r','')).join('\n');
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:900000,maxBuffer:4*1024*1024,stdio:['pipe','pipe','inherit']});
 if(r.status!==0)throw Error('Discovery failed');
 return parseTopics(r.stdout);
}
