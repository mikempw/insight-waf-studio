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
import {inspectDisk} from '../lib/rc88-vm-stream.mjs';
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
