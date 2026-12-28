// All enrollment and transport interactions are local synthetic fixtures.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {sha} from '../lib/rc88-saved-config.mjs';

const profiles=['asm,ltm','apm,ltm','afm,asm,avr,gtm,ltm'];
const targets=[1,2].map(i=>({id:100+i,name:'F5BIGIP'+i,host:'192.0.2.'+i,mac:'02:00:00:00:00:0'+i}));
const inventory=Buffer.from(JSON.stringify({controller:'192.0.2.10',targets}));
const anchor=sha(inventory);
const requested=()=>({result:'REQUESTED',provisioningVerified:false,rollbackVerified:false});
const reference=(i,modules=profiles[i])=>({name:targets[i].name,target:sha(targets[i].host),modules,
 disposableCopy:true,point:sha('point'+i),config:sha('config'+i),running:sha('running'+i),
 saved:sha('saved'+i),boot:sha('boot'+i)});

let state;
function reset(i,modules=profiles[i],fault={}){
 state={i,modules,reads:0,commands:[],frames:[],trace:[],...fault};
}
function observe(_,args,{input}){
 const {i,modules}=state,ref=reference(i);
 assert.equal(args.at(-2),'root@'+targets[i].host);
 assert.match(input,/set -eo pipefail/);
 assert.match(input,/show sys mcp-state .*\|grep full-config-load-succeed >\/dev\/null \|\| exit 64/);
 state.trace.push('read');
 const data=['192.0.2.50 3048 '+targets[i].host+' 22',ref.running,ref.saved,ref.boot,'0',modules];
 if(++state.reads===state.at){
  if(state.returned)return state.returned;
  data[state.field]=state.value;
 }
 return {status:0,stdout:data.join('\n')+'\n'};
}
function host(_,args){
 assert.equal(args.at(-2),'root@192.0.2.10');
 state.commands.push(args.at(-1));
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stderr=new PassThrough();
 child.stdin=new Writable({write(bytes,_,done){
  const line=bytes.toString().trim();
  state.frames.push(line.startsWith('{')?JSON.parse(line):line);
  if(line==='release'){
   child.stdout.end(state.release??'RESTORED\n');
   setImmediate(()=>{state.trace.push('closed');child.emit('close',state.exit??0)});
  }else child.stdout.write(state.frames.length===state.deny?'DENIED\n':'ISOLATED\n');
  done();
 }});
 return child;
}
const subject=new URL('rc94-isolated.mjs?module-tests',import.meta.url).href;
globalThis.labIsolationMocks={spawn:host,spawnSync:observe,sha,protectedFile:()=>inventory,
 setTimeout:async ms=>state.trace.push(ms)};
const mocks={
 'node:child_process':'export const {spawn,spawnSync}=globalThis.labIsolationMocks',
 'node:timers/promises':'export const {setTimeout}=globalThis.labIsolationMocks',
 'node:os':"export const userInfo=()=>({homedir:'/fixture'})",
 'node:fs':"export {readFileSync} from 'node:fs';export const realpathSync=x=>x,lstatSync=()=>({uid:101,mode:384,isSocket:()=>true})",
 '../lib/rc91-original-journal.mjs':'export const original=()=>({binding:{inventory:"'+anchor+'"}})',
 '../lib/rc88-saved-config.mjs':'export const {sha,protectedFile}=globalThis.labIsolationMocks'
};
const hooks=registerHooks({
 resolve(spec,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,spec))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[spec])};
  return next(spec,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===subject?{...out,source:'const process={getuid:()=>101};\n'+out.source}:out;
 }
});
const {connect,isolatedModule,isolatedCopy}=await import(subject).finally(()=>{
 hooks.deregister();delete globalThis.labIsolationMocks;
});
const link=i=>connect(targets[0].host,['/one','/two','/host'],anchor,i);

for(const i of [0,1]){
 test('Module lab slot '+(i+1)+' requires its unchanged enrollment and a pinned copy reference',async()=>{
  reset(i);
  const ref=reference(i),enrolled=link(i),tampered=link(i);
  tampered.guest[4]='/other';
  for(const fake of [tampered,structuredClone(enrolled),link(1-i),null])
   await assert.rejects(isolatedModule(fake,i,ref,'guard',requested));
  for(const patch of [...Object.keys(ref).map(k=>({[k]:undefined})),{name:targets[1-i].name},
   {target:sha(targets[1-i].host)},{disposableCopy:1},{disposableCopy:false},{extra:true},
   {modules:'asm,apm,ltm'},{modules:'ltm,asm'},{modules:'asm,ltm\n'},{modules:[]},{config:'bad'}])
   await assert.rejects(isolatedModule(enrolled,i,{...ref,...patch},'guard',requested));
  await assert.rejects(isolatedModule(enrolled,1-i,ref,'guard',requested));
  await assert.rejects(isolatedModule(enrolled,i,ref,'restore',requested));
  await assert.rejects(isolatedModule(enrolled,i,ref,'guard',requested,sha('dirty')));
  await assert.rejects(isolatedCopy(enrolled,reference(i,profiles[2]),'guard',requested));
  assert.equal(state.reads,0);
  assert.deepEqual(state.commands,[]);
 });

 test('Module lab slot '+(i+1)+' checks the original digests, empty scope and exact profile at all boundaries',async()=>{
  for(const modules of profiles)for(const stage of ['provision','guard']){
   reset(i,modules);
   const enrolled=link(i),ref=reference(i,modules),result=stage==='provision'?requested():{cleanup:true};
   const actual=await isolatedModule(enrolled,i,ref,stage,async(guest,client,confirm)=>{
    assert.deepEqual(guest,enrolled.guest);
    assert.deepEqual(client,enrolled.hypervisor);
    await confirm();
    return result;
   });
   assert.deepEqual(actual,result);
   assert.equal(state.reads,stage==='guard'?4:2);
   assert.deepEqual(state.trace,stage==='guard'?['read','read','read','closed',3000,'read']:['read','read','closed']);
   assert.equal(state.commands.length,1);
   assert.match(state.commands[0],/ module-copy$/);
   assert.deepEqual(state.frames[0],{id:targets[i].id,mac:targets[i].mac,slot:i+1,
    src:'192.0.2.50',port:3048,dst:targets[i].host,config:ref.config,point:ref.point,
    target:ref.target,disposableCopy:true,stage,modules});
   assert.deepEqual(state.frames.slice(1),['confirm','confirm','confirm','release']);
  }
  for(const at of [1,2,3,4])for(const field of [1,2,3,4,5]){
   reset(i,profiles[i],{at,field,value:field===4?'1':field===5?profiles[1-i]:sha('other')});
   await assert.rejects(isolatedModule(link(i),i,reference(i),'guard',()=>true));
   if(at>1)assert.equal(state.frames.at(-1),'release');
   else assert.equal(state.commands.length,0);
  }
 });
}

test('released module baseline logs only a bounded failure label and never retries or accepts a late clean read',async t=>{
 const log=[];
 t.mock.method(console,'error',(...args)=>log.push(args));
 const failure=status=>({returned:{status,stdout:'private-output',stderr:'private-error'}});
 for(const [label,fault] of [
  ['identity',failure(61)],['ssh-count',failure(62)],['readiness',failure(63)],
  ['mcp-state',failure(64)],['running-read',failure(65)],['saved-read',failure(66)],
  ['boot-read',failure(67)],['scope-read',failure(68)],['modules-read',failure(69)],
  ['ssh',failure(255)],['transport',failure(151)],
  ['timeout',{returned:{error:{code:'ETIMEDOUT',message:'private-error'},status:null}}],
  ['connection',{field:0,value:'192.0.2.50 3080 192.0.2.1 22'}],
  ['connection',{field:0,value:'private-connection'}],
  ['running',{field:1,value:sha('drift')}],['saved',{field:2,value:sha('other')}],
  ['boot',{field:3,value:sha('restarted')}],['scope',{field:4,value:'123'}],
  ['modules',{field:5,value:'private-module'}],['format',{field:2,value:'private-digest'}]
 ]){
  reset(0,profiles[2],{at:4,...fault});
  log.length=0;
  await assert.rejects(isolatedModule(link(0),0,reference(0,profiles[2]),'guard',()=>({wave:'reports'})),/unconfirmed/);
  assert.deepEqual(state.trace,['read','read','read','closed',3000,'read']);
  assert.deepEqual(log.map(args=>args.join(' ')),[
   'Qualification step fixture-closed','Qualification step isolated-baseline-confirmed',
   'Host connections restored','Qualification step released-baseline-failed-'+label
  ]);
 }
 for(const fault of [{exit:1},{release:'UNCONFIRMED\n'},{at:3,field:2,value:sha('drift')}]){
  reset(0,profiles[2],fault);
  await assert.rejects(isolatedModule(link(0),0,reference(0,profiles[2]),'guard',()=>true),/unconfirmed/);
  assert.deepEqual(state.trace,['read','read','read','closed']);
 }
});

test('Module provision never confirms success, fails on lost isolation and always requests host release',async()=>{
 for(const bad of [{result:'OBSERVED'},...['productionApproved','deploymentEnabled','rollbackVerified',
  'restored','provisioningVerified'].map(k=>({...requested(),[k]:true}))]){
  reset(0);
  await assert.rejects(isolatedModule(link(0),0,reference(0),'provision',()=>bad));
  assert.equal(state.frames.at(-1),'release');
 }
 for(const fault of [{deny:1},{deny:2},{deny:3},{exit:1},{release:'FAILED\n'}]){
  reset(1,profiles[1],fault);
  await assert.rejects(isolatedModule(link(1),1,reference(1),'provision',requested));
  assert.equal(state.frames.at(-1),'release');
 }
});

test('Concurrent slots cannot share a lab isolation run and failed work releases the reservation',async()=>{
 reset(0);
 await assert.rejects(isolatedModule(link(0),0,reference(0),'guard',async()=>{
  await assert.rejects(isolatedModule(link(1),1,reference(1),'guard',()=>true),/unconfirmed/);
  throw Error('simulated interruption');
 }),/simulated interruption/);
 assert.equal(state.commands.length,1);
 assert.equal(state.frames.at(-1),'release');
 reset(1);
 assert.equal(await isolatedModule(link(1),1,reference(1),'guard',()=>true),true);
});

test('Synthetic host pins disk-1069 and studio106lab, checks both slot layouts and verifies release',()=>{
 const script=String.raw`
import hashlib, io, sys, types
ns={'__name__':'test'}
exec(compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec'),ns)
sha=lambda s:hashlib.sha256(s.encode()).hexdigest()
# No real host command, filesystem inspection, network or clock activity.
ns['subprocess']=None
def reject(work):
 try:work()
 except RuntimeError:return
 raise AssertionError('Expected the lab copy guard to fail')
for slot,n in [(1,5),(2,3)]:
 vm=str(100+slot)
 mac='02:00:00:00:00:0'+str(slot)
 base='vm-'+vm+'-disk-'
 source='local-zfs:'+base+'0'
 clone='local-zfs:'+base+'1069'
 original='tank/vms/'+base+'0'
 active='tank/vms/'+base+'1069'
 parent=original+'@studio106lab'
 interfaces=['net'+str(i)+': virtio='+mac[:-1]+str(i+slot)+',bridge=vmbr0' for i in range(n)]
 cfg='\n'.join(['name: F5BIGIP'+str(slot),*interfaces,'virtio0: '+clone+',size=114G','unused1: '+source])
 dst='192.0.2.'+str(slot)
 row=dict(id=int(vm),slot=slot,mac=mac,src='192.0.2.50',port=3048,dst=dst,config=sha(cfg+'\n'),point=sha('12345'),
  disposableCopy=True,stage='guard',modules='asm,ltm',target=sha(dst))
 ports=['tap'+vm+'i'+str(i) for i in range(n)]
 def validate(request=row,config=cfg,origin=parent,written='0',guid='12345',running='running',pending='',
              clonepath=active,sourcepath=original,copy=True,module=True):
  def fake(*args):
   if args==('qm','config',vm,'--current'):return config
   if args==('qm','status',vm):return 'status: '+running
   if args==('qm','pending',vm):return pending
   if args==('pvesm','path',source):return '/dev/zvol/'+sourcepath
   if args==('pvesm','path',clone):return '/dev/zvol/'+clonepath
   if args==('pvesm','path',clone.replace('1069','9497')):return '/dev/zvol/'+active.replace('1069','9497')
   if args[:4]==('zfs','get','-Hpo','value'):
    return {('origin',active):origin,('written@studio106lab',original):written,('guid',parent):guid}[args[4:]]
   raise AssertionError(args)
  ns['run']=fake
  ns['permitted_request'](request,copy,module=module)
  assert ns['validate_host'](request,copy,module=module)==ports
 for stage in ['guard','provision']:
  for profile in ['asm,ltm','apm,ltm','afm,asm,avr,gtm,ltm']:
   validate(request=dict(row,stage=stage,modules=profile))
 for patch in [dict(target=sha('other')),dict(slot=3),dict(disposableCopy=1),dict(stage='copy'),
               dict(config=sha('other')),dict(point=sha('other')),dict(modules='ltm,asm'),dict(disk=clone)]:
  reject(lambda:validate(request=dict(row,**patch)))
 for fault in [dict(copy=False),dict(module=False),dict(module=False,copy=False),dict(origin=original+'@studio10waf'),
               dict(origin='-'),dict(written='1'),dict(written='-'),dict(pending='+virtio1'),
               dict(guid='54321'),dict(running='stopped'),dict(clonepath=original),dict(sourcepath='other/'+original)]:
  reject(lambda:validate(**fault))
 for bad in [cfg.replace('unused1','unused0'),cfg.replace('vmbr0','vmbr1'),cfg.replace('F5BIGIP'+str(slot),'F5BIGIP9'),
             cfg.replace(mac,'02:00:00:00:00:ff'),cfg.replace(clone,source),cfg.replace(clone,clone.replace('1069','9497')),
             cfg+'\nunused1: '+source,cfg+'\nvirtio1: '+source,cfg+'\nvirtio1: '+clone,cfg+'\nnet7: virtio=x,bridge=vmbr0']:
  reject(lambda:validate(request=dict(row,config=sha(bad+'\n')),config=bad))
 waf={k:v for k,v in row.items() if k not in ('target','modules')}
 reject(lambda:validate(request=waf,module=False))
 reject(lambda:validate(request=waf))
 ordinary={k:v for k,v in waf.items() if k not in ('stage','disposableCopy')}
 reject(lambda:validate(request=ordinary,copy=False,module=False))
 reject(lambda:validate(request=ordinary))

# Confirm the module selector survives every check, including release.
calls=[]
def validate_stub(request,copy=False,*,module=False):
 assert copy is True and module is True and request==row
 calls.append('verified')
 return ports
ns['validate_host']=validate_stub
ns['subprocess']=types.SimpleNamespace(DEVNULL=None,Popen=lambda *a,**k:types.SimpleNamespace(poll=lambda:None))
ns['time']=types.SimpleNamespace(sleep=lambda x:None,monotonic=lambda:0)
ns['sys']=types.SimpleNamespace(stdin=io.StringIO('confirm\nrelease\n'),stderr=io.StringIO())
ns['select']=types.SimpleNamespace(select=lambda *a:(True,None,None))
ns['os']=types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda _:False),
 listdir=lambda p:[ports[1],'st94vclient'] if 'st94br1' in p else [ports[2],'st94vbackend'])
ns['run']=lambda *a:'clean'
bridges={p:'vmbr0' for p in ports}
def stage(stack,p,bridge,side):
 bridges[p]=bridge
 stack.callback(bridges.__setitem__,p,'vmbr0')
ns['master']=bridges.get
ns['isolate']=stage
ns['quarantine']=lambda *a:'saved'
ns['filters']=lambda p:'saved'
ns['stop']=lambda _:None
ns['protect'](row,True,module=True)
assert calls==['verified']*4
`;
 const result=spawnSync(process.platform==='win32'?'python':'python3',
  ['-B','-',fileURLToPath(new URL('rc94-isolate.py',import.meta.url))],{input:script,encoding:'utf8',timeout:5000});
 assert.equal(result.status,0,result.stderr||result.error?.message);
 assert.equal(result.stdout.replaceAll('\r\n','\n'),'ISOLATED\nISOLATED\nRESTORED\n');
});
