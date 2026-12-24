import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {Readable} from 'node:stream';
import {archiveScript} from './rc88-archive.mjs';
import {archiveRequest} from '../scripts/rc88-vm-backup.mjs';
import {sealArchive,verifyArchive} from '../lib/rc88-vm-stream.mjs';

test('VM frames reject modification, truncation, extra bytes, wrong slot, wrong key and overwrite',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync(tmpdir()+'/sealed-'),path=dir+'/vm',key=randomBytes(32);
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const input=[randomBytes(32),randomBytes(4200000),randomBytes(43)];
 const expected=await sealArchive(Readable.from(input),path,key,{slot:0});
 assert.equal(expected.bytes,4200075);
 assert.deepEqual(await verifyArchive(path,key,{slot:0}),expected);
 await assert.rejects(sealArchive(Readable.from(input),path,key,{slot:1}));
 await assert.rejects(verifyArchive(path,randomBytes(32),{slot:0}));
 await assert.rejects(verifyArchive(path,key,{slot:1}));
 const original=readFileSync(path);
 assert.equal(original.includes(input[0]),false);
 const changed=Buffer.from(original);changed[333]^=1;
 for(const data of [changed,original.subarray(0,-20),Buffer.concat([original,Buffer.alloc(1)])]){
  writeFileSync(path,data);
  await assert.rejects(verifyArchive(path,key,{slot:0}));
 }
});

test('fixed host backup scope accepts no command arguments, guest commands or other VM identities',()=>{
 const t={id:123,name:'F5BIGIP1',mac:'02:00:00:00:00:01'};
 const script=archiveScript(t,0);
 assert.match(script,/vzdump "\$id" --mode snapshot --stdout 1 --compress 0 --remove 0/);
 assert.doesNotMatch(script,/--all|qm (?:set|stop|start|restore|snapshot)|tmsh|--script/);
 for(const bad of [{id:'123'},{id:0},{name:'other'},{mac:'x'}])assert.throws(()=>archiveScript({...t,...bad},0));
 assert.throws(()=>archiveScript(t,1));
 const last=JSON.parse(archiveRequest().trim().split('\n').at(-1));
 assert.deepEqual(last.params,{name:'bigip_lab_archive_rc88',arguments:{}});
});

import {zstdCompressSync} from 'node:zlib';
import {open,link,unlink} from 'node:fs/promises';
import {inspectDisk,inspectRestoreDisk} from '../lib/rc88-vm-stream.mjs';
import {auditVma} from '../lib/rc88-vma-audit.mjs';

const target={id:123,name:'F5BIGIP1',mac:'02:00:00:00:00:01'};
function example(storage='local:vm-123-disk-0,size=1G'){
 const header=Buffer.alloc(16384);
 header.writeUInt32BE(0x564d4100);
 header.writeUInt32BE(1,4);
 header.writeUInt32BE(12288,48);
 header.writeUInt32BE(header.length,56);
 let offset=1;
 function blob(v){
  const p=offset,bytes=Buffer.from(v+'\0');
  header.writeUInt16LE(bytes.length,12288+p);
  bytes.copy(header,12290+p);offset+=bytes.length+2;
  return p;
 }
 header.writeUInt32BE(blob('qemu-server.conf'),2044);
 header.writeUInt32BE(blob('name: F5BIGIP1\nnet0: virtio=02:00:00:00:00:01\nvirtio0: '+storage+'\n'),3068);
 header.writeUInt32BE(blob('drive-virtio0'),4128);
 header.writeBigUInt64BE(1n<<30n,4136);
 header.writeUInt32BE(offset,52);
 const chunks=[header];
 let index=0;
 while(index<16384){
  const h=Buffer.alloc(512);
  h.writeUInt32BE(0x564d4145);
  for(let i=0;i<59&&index<16384;i++,index++){
   h[43+8*i]=1;
   h.writeUInt32BE(index,44+8*i);
  }
  chunks.push(h);
  if(chunks.length===2){
   h.writeUInt16BE(1,6);h.writeUInt16BE(1,40);
   const sector=Buffer.alloc(4096);sector.writeUInt16BE(0x55aa,510);
   chunks.push(sector);
  }
 }
 return Buffer.concat(chunks);
}

test('encrypted disk coverage checks VM identity, boot sector, sparse clusters and exact EOF',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync(tmpdir()+'/vma-check-'),path=dir+'/vm',key=randomBytes(32),binding={slot:0};
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const data=example();
 const saved=await sealArchive(Readable.from([zstdCompressSync(data)]),path,key,binding);
 const {result,disk}=await inspectDisk(path,key,binding,target);
 assert.deepEqual(result,saved);
 assert.deepEqual(disk,{vmIdentityMatched:true,attachedDisks:1,diskGiB:1,
  clusters:16384,zeroClusters:16383,bootSignature:true,guestRestoreTested:false});
 for(const edit of [{id:124},{mac:'02:00:00:00:00:02'},{name:'other'}]){
  await assert.rejects(inspectDisk(path,key,binding,{...target,...edit}));
 }
 for(const change of [b=>b.writeUInt32BE(0,16384+52),b=>b.writeUInt32BE(16384,16384+52),
  b=>b.writeUInt16BE(0,16384+512+510),b=>b.writeUInt32BE(0,4128),b=>b.writeUInt16BE(2,16384+6)]){
  const altered=Buffer.from(data);
  change(altered);
  await assert.rejects(auditVma(Readable.from([altered]),target));
 }
 for(const invalid of [data.subarray(0,-512),data.subarray(0,-5),Buffer.concat([data,Buffer.alloc(1)])]){
  await assert.rejects(auditVma(Readable.from([invalid]),target));
 }
});

test('archive accepts only the original single attached disk with one capacity',async()=>{
 const disk='local:vm-123-disk-0,size=1G';
 const audit=storage=>auditVma(Readable.from([example(storage)]),target);
 await audit(disk+'\nide2: none,media=cdrom\nunused0: local:vm-123-disk-1');
 for(const invalid of ['other:vm-124-disk-0,tag=:vm-123-disk-0,size=1G',
  'local:vm-123-disk-X,size=1G',disk+',size=2G',disk+',shared=1',disk+',snapshot=1',
  disk+',backup=0',disk+', size=2G',disk+',media=cdrom',disk+',discard=on,discard=off',disk+'\nagent: 1',disk+'\nhookscript: some-hook',disk+'\nname:other',disk+'\nscsi0: local:vm-123-disk-1',disk+'\nide2: local:test.iso,media=cdrom']){
  await assert.rejects(audit(invalid),/disk config|attached storage|VM field/);
 }
});

test('VMA rejects orphan records, reserved device entries and trailing empty extents',async()=>{
 const data=example();
 const empty=Buffer.alloc(512);
 empty.writeUInt32BE(0x564d4145);
 await assert.rejects(auditVma(Readable.from([data,empty]),target),/extent size/);
 for(const alter of [
  b=>b.writeUInt32BE(1,3072),
  b=>b.writeUInt32BE(1,4096),
  b=>{
   b.writeUInt32BE(b.readUInt32BE(2044),2048);
   b.writeUInt32BE(b.readUInt32BE(3068),3072);
   b.writeUInt32BE(0xffffffff,3068);
  }
 ]){
  const invalid=Buffer.from(data);
  alter(invalid);
  await assert.rejects(auditVma(Readable.from([invalid]),target),/VM config|reserved device/);
 }
});

test('VMA restores fragmented input and sparse and dense cluster masks in memory',async()=>{
 const data=example();
 for(const mask of [3,0x8001,0xffff]){
  const n=mask===0xffff?16:2;
  const first=Buffer.from(data.subarray(0,16384+512));
  first.writeUInt16BE(n,16384+6);
  first.writeUInt16BE(mask,16384+40);
  const raw=Buffer.concat([first,data.subarray(first.length,first.length+4096),
   Buffer.alloc((n-1)*4096,42),data.subarray(first.length+4096)]);
  async function* fragment(){
   for(let i=0;i<raw.length;i+=301)yield raw.subarray(i,i+301);
  }
  const report=await auditVma(fragment(),target);
  assert.equal(report.zeroClusters,16383);
  assert.equal(report.guestRestoreTested,false);
 }
});

// The synthetic 1 GiB layout allocates only a few KiB on tmpfs. Put the
// physical data out of order, and leave a large sparse tail after cluster 2.
function restoreFixture(){
 const raw=example(),first=16384,body=first+512;
 const head=Buffer.from(raw.subarray(0,body));
 head.writeUInt16BE(19,first+6);
 for(const [i,index,mask] of [[0,2,0xffff],[1,0,1],[2,1,0x8002]]){
  head.writeUInt16BE(mask,first+40+i*8);
  head.writeUInt32BE(index,first+44+i*8);
 }
 return Buffer.concat([head,Buffer.alloc(65536,0x71),raw.subarray(body,body+4096),
  Buffer.alloc(4096,0x46),Buffer.alloc(4096,0x31),raw.subarray(body+4096)]);
}

test('attended disk reconstruction preserves positions, sparse sectors, boot and capacity',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync('/dev/shm/rc88-test-'),path=dir+'/source',key=randomBytes(32),binding={slot:0};
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const data=restoreFixture();
 await sealArchive(Readable.from([zstdCompressSync(data)]),path,key,binding);
 const reference=await inspectDisk(path,key,binding,target);
 const handle=await open(dir+'/raw','wx+',0o600);
 try{
  const restored=await inspectRestoreDisk(path,key,binding,target,handle);
  assert.deepEqual(restored,reference);
  assert.equal(restored.disk.zeroClusters,16381);
  assert.equal(restored.disk.guestRestoreTested,false);
  const st=await handle.stat();
  assert.equal(st.size,1024**3);
  assert.ok(st.blocks*512<1024**2);
  const read=async(position,n)=>{
   const out=Buffer.alloc(n,0xff);
   assert.equal((await handle.read(out,0,n,position)).bytesRead,n);
   return out;
  };
  const expected=Buffer.alloc(4*65536);
  expected.writeUInt16BE(0x55aa,510);
  expected.fill(0x46,65536+4096,65536+2*4096);
  expected.fill(0x31,2*65536-4096,2*65536);
  expected.fill(0x71,2*65536,3*65536);
  assert.ok((await read(0,expected.length)).equals(expected));
  assert.ok((await read(st.size-4096,4096)).equals(Buffer.alloc(4096)));
  await assert.rejects(inspectRestoreDisk(path,key,binding,target,handle));
  assert.equal((await handle.stat()).size,st.size);
  assert.ok((await read(0,expected.length)).equals(expected));
 }finally{await handle.close()}
});

test('disk reconstruction refuses unsafe destinations and discards incomplete outputs',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync('/dev/shm/rc88-invalid-'),path=dir+'/source',key=randomBytes(32),binding={slot:0};
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const data=restoreFixture();
 await sealArchive(Readable.from([zstdCompressSync(data)]),path,key,binding);
 const raw=dir+'/raw';
 const restore=(h,p=path)=>inspectRestoreDisk(p,key,binding,target,h);
 await assert.rejects(restore(raw));
 const handle=await open(raw,'wx+',0o600);
 try{
  await handle.chmod(0o640);
  await assert.rejects(restore(handle));
  await handle.chmod(0o600);
  await link(raw,dir+'/alias');
  await assert.rejects(restore(handle));
  await unlink(dir+'/alias');
  for(const flags of ['a+','r']){
   const other=await open(raw,flags);
   try{await assert.rejects(restore(other))}finally{await other.close()}
  }
  const truncated=dir+'/short';
  await sealArchive(Readable.from([zstdCompressSync(data.subarray(0,-512))]),truncated,key,binding);
  await assert.rejects(restore(handle,truncated),/disk coverage/);
  assert.equal((await handle.stat()).size,0);
  const damaged=readFileSync(path);
  damaged[damaged.length-1]^=1;
  writeFileSync(path,damaged);
  await assert.rejects(restore(handle));
  assert.equal((await handle.stat()).size,0);
 }finally{await handle.close()}
});
