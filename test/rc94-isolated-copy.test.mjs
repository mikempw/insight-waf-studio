import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {sha} from '../lib/rc88-saved-config.mjs';

const target={id:102,name:'F5BIGIP2',host:'192.0.2.2',mac:'02:00:00:00:00:02'};
const primary={id:101,name:'F5BIGIP1',host:'192.0.2.1',mac:'02:00:00:00:00:01'};
const inventory=Buffer.from(JSON.stringify({controller:'192.0.2.20',targets:[primary,target]}));
const anchor=sha(inventory);
const reference={name:target.name,modules:'apm,ltm',disposableCopy:true,target:sha(target.host),
 running:sha('running'),boot:sha('boot'),saved:sha('saved'),config:sha('config'),point:sha('snapshot')};
const guard={...reference,modules:'asm,ltm'};
const requested=()=>({result:'REQUESTED',provisioningVerified:false,rollbackVerified:false});

// Every transport and enrolled file lookup is synthetic. Only the helper source is read.
let state;
function reset(options={}){
 state={reads:0,commands:[],frames:[],modules:'apm,ltm',...options};
}
function read(){
 const {running,saved,boot}=reference;
 const values=['192.0.2.100 3456 '+target.host+' 22',running,saved,boot,'0',state.modules];
 if(++state.reads===state.at)values[state.index]=state.value;
 return {status:0,stdout:values.join('\n')+'\n'};
}
function host(_,args){
 state.commands.push(args.at(-1));
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stderr=new PassThrough();
 child.stdin=new Writable({write(data,encoding,done){
  const line=data.toString().trim();
  state.frames.push(line.startsWith('{')?JSON.parse(line):line);
  if(line==='release'){
   child.stdout.end(state.release??'RESTORED\n');
   setImmediate(()=>child.emit('close',state.exit??0));
  }else child.stdout.write(state.frames.length===state.deny?'DENIED\n':'ISOLATED\n');
  done();
 }});
 return child;
}
const subject=new URL('rc94-isolated.mjs?copy-tests',import.meta.url).href;
const mocks={
 'node:child_process':'export const {spawn,spawnSync}=globalThis.mockCopyHost',
 'node:fs':"export {readFileSync} from 'node:fs';export const realpathSync=x=>x,lstatSync=()=>({uid:101,mode:384,isSocket:()=>true})",
 'node:os':"export const userInfo=()=>({homedir:'/fixture'})",
 '../lib/rc91-original-journal.mjs':'export const original=()=>({binding:{inventory:"'+anchor+'"}})',
 '../lib/rc88-saved-config.mjs':'export const {sha,protectedFile}=globalThis.mockCopyHost'
};
globalThis.mockCopyHost={spawn:host,spawnSync:read,sha,protectedFile:()=>inventory};
const hooks=registerHooks({
 resolve(spec,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,spec))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[spec])};
  return next(spec,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  if(url===subject)return {...out,source:'const process={getuid:()=>101};\n'+out.source};
  return out;
 }
});
const {connect,observe,isolated,isolatedCopy}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.mockCopyHost});
const link=(index=1)=>connect(primary.host,['/one','/two','/host'],anchor,index);

test('only the unchanged secondary enrollment and stage-specific copy reference can enter',async()=>{
 reset();
 const secondary=link(),modified=link();
 modified.guest[4]='/one';
 for(const item of [modified,structuredClone(secondary),link(0)])
  await assert.rejects(isolatedCopy(item,reference,'provision',requested));
 for(const [field,value] of Object.entries({...Object.fromEntries(Object.keys(reference).map(k=>[k,undefined])),
  target:sha(primary.host),name:primary.name,modules:'asm,ltm',disposableCopy:1}))
  await assert.rejects(isolatedCopy(secondary,{...reference,[field]:value},'provision',requested));
 for(const stage of ['guard','other',undefined])await assert.rejects(isolatedCopy(secondary,reference,stage,requested));
 await assert.rejects(isolatedCopy(secondary,reference,'provision',requested,sha('fixture')));
 assert.equal(state.reads,0);
 assert.deepEqual(state.commands,[]);
});

test('provision checks the empty baseline twice, confirms before and after, only returns REQUESTED',async()=>{
 reset();
 const secondary=link();
 const result=await isolatedCopy(secondary,reference,'provision',async(guest,client,confirm)=>{
  assert.deepEqual(guest,secondary.guest);
  assert.deepEqual(client,secondary.hypervisor);
  await confirm();
  return requested();
 });
 assert.deepEqual(result,requested());
 assert.equal(state.reads,2);
 assert.match(state.commands[0],/ disposable-copy$/);
 assert.deepEqual(state.frames[0],{id:target.id,mac:target.mac,slot:2,config:reference.config,point:reference.point,
  src:'192.0.2.100',port:3456,dst:target.host,disposableCopy:true,stage:'provision'});
 assert.deepEqual(state.frames.slice(1),['confirm','confirm','confirm','release']);
 for(const bad of [{result:'RESTORED'},...['restored','provisioningVerified','rollbackVerified','productionApproved','deploymentEnabled'].map(k=>({...requested(),[k]:true}))]){
  reset();
  await assert.rejects(isolatedCopy(secondary,reference,'provision',()=>bad));
  assert.equal(state.frames.at(-1),'release');
 }
});

test('unexpected guest, lost isolation or unconfirmed host return cannot pass',async()=>{
 for(const fault of [{at:1,index:4,value:'1'},{at:2,index:5,value:'asm,ltm'},{at:2,index:1,value:sha('drift')},
  {deny:1},{deny:2},{deny:3},{release:'FAILED\n'},{exit:1}]){
  reset(fault);
  let ran=false;
  await assert.rejects(isolatedCopy(link(),reference,'provision',()=>{ran=true;return requested()}));
  assert.equal(ran,!!(fault.deny===3||fault.release||fault.exit));
  if(state.commands.length)assert.equal(state.frames.at(-1),'release');
 }
});

test('guard checks full ASM guest before and after returning the host, ordinary path stays strict',async()=>{
 const secondary=link();
 reset({modules:'asm,ltm'});
 assert.throws(()=>observe(secondary,1));
 await assert.rejects(isolated(secondary,1,guard,requested));
 assert.equal(state.commands.length,0);
 reset({modules:'asm,ltm'});
 assert.equal(await isolatedCopy(secondary,guard,'guard',()=>true),true);
 assert.equal(state.frames[0].stage,'guard');
 assert.equal(state.reads,4);
 for(const at of [3,4])for(const index of [1,2,3,4,5]){
  reset({modules:'asm,ltm',at,index,value:index===4?'1':index===5?'apm,ltm':sha('drift')});
  await assert.rejects(isolatedCopy(secondary,guard,'guard',()=>true));
  assert.equal(state.frames.at(-1),'release');
 }
 reset({at:3,index:5,value:'asm,ltm'});
 await assert.rejects(isolated(secondary,1,reference,requested));
 assert.doesNotMatch(state.commands[0],/ disposable-copy$/);
 assert.equal(Object.hasOwn(state.frames[0],'disposableCopy'),false);
 assert.equal(Object.hasOwn(state.frames[0],'stage'),false);
});

test('host helper requires a detached, untouched original and the pinned clone snapshot',()=>{
 const script=String.raw`
import sys,hashlib
ns={'__name__':'fixture'}
exec(compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec'),ns)
sha=lambda x:hashlib.sha256(x.encode()).hexdigest()
mac='02:00:00:00:00:02'
source='local-zfs:vm-102-disk-0'
clone=source[:-1]+'9497'
dataset='zpool/data/vm-102-disk-0'
parent=dataset+'@studio10waf'
active=dataset[:-1]+'9497'
config='name: F5BIGIP2\nnet0: virtio='+mac+',bridge=vmbr0\nnet1: virtio=1,bridge=vmbr0\nnet2: virtio=2,bridge=vmbr0\nvirtio0: '+clone+',size=114G\nunused1: '+source
x=dict(id=102,slot=2,mac=mac,src='192.0.2.100',dst='192.0.2.2',port=3456,config=sha(config+'\n'),point=sha('12345'),disposableCopy=True,stage='guard')
def validate(request=x,copy=True,cfg=config,origin=parent,written='0',point='12345',pending='',path=dataset):
 def fake(*args):
  if args==('qm','config','102','--current'):return cfg
  if args==('qm','status','102'):return 'status: running'
  if args==('qm','pending','102'):return pending
  if args==('pvesm','path',clone):return '/dev/zvol/'+active
  if args==('pvesm','path',source):return '/dev/zvol/'+path
  if args[:4]==('zfs','get','-Hpo','value'):
   return {('origin',active):origin,('written@studio10waf',dataset):written,('guid',parent):point,
     ('guid',dataset+'@studio94service'):'54321'}[args[4:]]
  raise AssertionError(args)
 ns['run']=fake
 ns['permitted_request'](request,copy)
 assert ns['validate_host'](request,copy)==['tap102i0','tap102i1','tap102i2']
def reject(**kwargs):
 try: validate(**kwargs)
 except RuntimeError:return
 raise AssertionError(kwargs)
validate()
validate(request=dict(x,stage='provision'))
reject(copy=False)
for fields in [dict(disposableCopy=1),dict(slot=1),dict(stage='restore'),dict(extra=True),dict(config=sha('bad')),dict(point=sha('bad'))]:
 reject(request=dict(x,**fields))
for fault in [dict(written='1'),dict(written='-'),dict(origin='-'),dict(origin=dataset+'@studio94service'),
              dict(path='other/'+dataset),dict(point='54321'),dict(pending='+disk')]:
 reject(**fault)
for bad in [config.replace('unused1','unused0'),config.replace('F5BIGIP2','F5BIGIP1'),config.replace('vmbr0','vmbr1'),
            config.replace(mac,'00:00:00:00:00:00'),config+'\nunused1: '+source,config+'\nvirtio1: '+source,
            config.replace(clone,source),config.replace(source,clone)]:
 reject(cfg=bad,request=dict(x,config=sha(bad+'\n')))
ordinary={k:v for k,v in x.items() if k not in ['stage','disposableCopy']}
reject(request=ordinary)
reject(request=ordinary,copy=False)
original=config.split('\nunused1')[0].replace(clone,source)
validate(request=dict(ordinary,config=sha(original+'\n'),point=sha('54321')),copy=False,cfg=original)
`;
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-B','-',fileURLToPath(new URL('rc94-isolate.py',import.meta.url))],{input:script,encoding:'utf8',timeout:5000});
 assert.equal(result.status,0,result.stderr||result.error?.message);
});
