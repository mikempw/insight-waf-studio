// An attended MCP tool for one fixed, isolated service. The caller supplies
// only pinned SSH transports, never commands, targets or response data over MCP.
import {readFileSync} from 'node:fs';
import {spawn,spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {priority} from './rc32-live.mjs';
import {dualUndo} from './rc29-network.mjs';

const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
export const change='modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group 15 } }';
export const undo=change.replace('priority-group 15','priority-group 5');
export const controllerUndo=Object.freeze([0,1,3,2,4,5,7,6].map(i=>dualUndo[i]));
export function setup(){
 assert.equal(priority.length,8);
 assert.equal(dualUndo.length,8);
 return [...['probe','interactive','transport-probe'].map(f=>read('../offline/src/'+f+'.sh')),
  'create=('+priority.map(line=>quote(line.replace(/ tag 329[01] /,' '))).join(' ')+')',
  'remove=('+controllerUndo.map(quote).join(' ')+')',
  'change='+quote(change),'undo='+quote(undo),read('./rc50-setup.sh')].join('\n');
}
export function program(){return setup()+'\n'+read('./rc49-service.sh')}
const phases={BEFORE:'A',CHANGED:'B',REVERTED:'A'};
function sample(args,phase,fault=false,rehearsal=false){
 const client=phase!=='BACKENDS';
 const want=fault&&phase==='CHANGED'?'X':client?phases[phase]:'AB';
 assert.ok(want);
 const input=`import http.client,time
def get(ip,port):
 c=http.client.HTTPConnection(ip,port,timeout=1)
 try:
  c.request("GET","${fault&&client?'/rc49-health':'/'}",headers={"Connection":"close"})
  r=c.getresponse()
  body=r.read(32)
  if r.status==503 and body==b"B": return "X"
  if r.status==200 and body in (b"A",b"B",b"A\\n",b"B\\n"):
   return body[:1].decode("ascii")
 except (OSError,http.client.HTTPException):
  pass
 finally:
  c.close()
 return "?"
`+(client?`
deadline=time.monotonic()+55
rounds=0
while time.monotonic()<deadline:
 sample="".join(get("198.18.77.3",80) for i in range(8))
 print(sample,flush=True)
 rounds=rounds+1 if sample=="${want}"*8 else 0
 if rounds==2: break
 time.sleep(2)
else: raise SystemExit(1)
`:`
print("".join(get(ip,8443) for ip in ["198.18.78.4","198.18.78.5"]))
`);
 const r=spawnSync('/usr/bin/ssh',[...args,'ip netns exec '+(rehearsal?'st94':'s49')+(client?'client':'backend')+' python3 -'],{input,encoding:'utf8',timeout:72000,maxBuffer:2048});
 const samples=r.stdout?.trim().split('\n')??[];
 console.error(phase,r.status,samples.filter(s=>/^[ABX?]{2,8}$/.test(s)));
 assert.equal(r.status,0);
 if(!client)assert.deepEqual(samples,['AB']);
 else if(want==='X')assert.deepEqual(samples.slice(-2),['XXXXXXXX','XXXXXXXX']);
 else assertSamples(phase,samples);
 return samples;
}
export function assertSamples(phase,samples){
 assert.ok(Object.hasOwn(phases,phase));
 assert.ok(samples.every(s=>/^[ABX?]{8}$/.test(s)));
 assert.deepEqual(samples.slice(-2),[phases[phase].repeat(8),phases[phase].repeat(8)]);
}
export function exercise(args,clientArgs,fault=false){
 return execute(args,clientArgs,fault,null);
}
export function recoveryProgram(modules,running){
 assert.ok(['asm,ltm','apm,ltm'].includes(modules));
 assert.match(running,/^[a-f0-9]{64}$/);
 const source=program();
 assert.equal(source.split('batch "${create[@]}" &&').length,2);
 return 'modules='+modules+'\n'+source.replace('batch "${create[@]}" &&',
  '[[ "$(awk \'{print $5}\' <<< "$first")" = '+running+' ]] || exit 82\n'+
  'batch "${create[@]}" &&');
}
export async function exerciseRecovery(guest,client,admission){
 assert.equal(typeof admission.confirm,'function');
 return execute(guest,client,false,admission);
}
async function execute(args,clientArgs,fault,admission){
 assert.equal(typeof fault,'boolean');
 const probe=(phase,fault=false)=>sample(clientArgs,phase,fault,!!admission);
 const origins=probe('BACKENDS');
 const body=admission?recoveryProgram(admission.modules,admission.running):program();
 if(admission)await admission.confirm('START');
 const process=spawn('/usr/bin/ssh',[...args,'/bin/bash -c '+quote(body)],{stdio:['pipe','pipe','ignore'],timeout:420000});
 const closed=once(process,'close');
 process.stdin.on('error',()=>{});
 const lines=createInterface({input:process.stdout,crlfDelay:Infinity});
 const phasesSeen=[],samples={};
 let profile=false,restored=false,recovered=false,failure;
 for await(const line of lines){
  try{
   if(!profile){
    assert.match(line,/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
    profile=true;
   }else if(line==='RECOVERED_HTTP_503'){
    assert.ok(fault&&!recovered&&!restored&&phasesSeen.length===3);
    recovered=true;
   }else if(line==='RESTORED'){
    assert.equal(restored,false);
    restored=true;
   }else{
    assert.ok(!failure&&!restored&&Object.hasOwn(phases,line)&&line===Object.keys(phases)[phasesSeen.length]);
    probe('BACKENDS');
    samples[line]=probe(line,fault);
    if(admission)await admission.confirm(line);
    phasesSeen.push(line);
    process.stdin.write(line+(fault&&line==='CHANGED'?'-FAILED':'-OK')+'\n');
   }
  }catch(e){failure??=e;process.stdin.end();}
 }
 const [status]=await closed;
 console.error('RC49',status,phasesSeen,restored);
 if(failure)throw failure;
 assert.equal(status,0);
 assert.ok(restored&&profile&&recovered===fault);
 assert.deepEqual(phasesSeen,Object.keys(phases));
 return {result:'OBSERVED',rows:[{build:'17.5.1.6/0.0.25',modules:admission?.modules??'asm,ltm',origins,samples,restored,outcome:fault?'RECOVERED_HTTP_503':'REHEARSED',productionApproved:false}]};
}
