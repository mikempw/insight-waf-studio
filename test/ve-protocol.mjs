// Opt-in, operator-attended transport test. No proposal, configuration or key input over MCP.
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
const tool={name:'bigip_lab_empty_transaction',description:'Check standalone lab transaction syntax without staging any edits.',
 inputSchema:{type:'object',properties:{},additionalProperties:false}};
const script=['probe.sh','transport-probe.sh'].map(file=>readFileSync(new URL('../offline/src/'+file,import.meta.url),'utf8')).join('\n');
function probe(){
 const [account,host,pins,confirm]=process.argv.slice(2);
 if(!isIPv4(host)||confirm!=='validate-empty@'+host||!/^\w[\w.-]{0,62}$/.test(account)||!/^\/[a-zA-Z0-9_./-]+$/.test(pins||''))throw Error();
 const r=spawnSync('/usr/bin/ssh',['-T','-F','/dev/null','-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',
  '-oUserKnownHostsFile='+pins,'-oNumberOfPasswordPrompts=1','-oPreferredAuthentications=keyboard-interactive',
  '--',account+'@'+host,'bash -s'],{input:script,encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
 if(r.status!==0||!['INTERACTIVE_ONLY','UNCONFIRMED'].includes(r.stdout.trim())&&!/^17\.5\.1\.6 [0-9.]+ (nominal|minimum|dedicated) Standalone( [a-f0-9]{64}){3}$/.test(r.stdout.trim()))throw Error();
 return {result:r.stdout.trim().includes(' ')?'BATCH':r.stdout.trim(),unchanged:true,proposalVerified:false};
}
let phase=0;
for await(const line of createInterface({input:process.stdin})){
 const q=JSON.parse(line);
 const reply=result=>console.log(JSON.stringify({jsonrpc:'2.0',id:q.id,result}));
 if(q.jsonrpc!=='2.0')break;
 if(!phase&&q.method==='initialize'&&q.params?.protocolVersion==='2025-11-25'){
   reply({protocolVersion:'2025-11-25',capabilities:{tools:{}},serverInfo:{name:'empty-lab-test',version:'1'}});phase=1;
 }else if(phase===1&&q.method==='notifications/initialized')phase=2;
 else if(phase===2&&q.method==='tools/list')reply({tools:[tool]});
 else if(phase===2&&q.method==='tools/call'&&q.params?.name===tool.name&&JSON.stringify(q.params.arguments)==='{}'){
   console.error(new Date().toISOString(),tool.name,'started');
   try{
     const data=probe();
     console.error(new Date().toISOString(),tool.name,data.result);
     reply({content:[{type:'text',text:JSON.stringify(data)}],isError:data.result!=='BATCH'});
   }catch{
     console.error(new Date().toISOString(),tool.name,'unconfirmed');
     reply({isError:true,content:[{type:'text',text:'Stop and inspect device. State unconfirmed.'}]});
   }
   break;
 }else break;
}
