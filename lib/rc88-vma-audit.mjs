// Cluster verifier for the single-disk VMA v1 layout emitted for these VEs.
// Format reference: https://lists.proxmox.com/pipermail/pve-devel/2012-November/004704.html
// Ordinary audits discard the disk. For isolated recovery only, the caller
// can consume validated cluster bytes before scratch is reused. No VM boot,
// guest restoration or appliance verification is inferred.
const requireValid=(ok,part)=>{if(!ok)throw Error('Archive check failed: '+part)};
const cluster=65536,sector=4096;
function header(data,target){
 const start=data.readUInt32BE(48),size=data.readUInt32BE(52);
 requireValid(start>=12288&&start+size<=data.length,'directory');
 const blobs=new Map();
 for(let p=start+1;p<start+size;){
  requireValid(p+2<=start+size,'record');
  const n=data.readUInt16LE(p);
  requireValid(p+2+n<=start+size,'record length');
  blobs.set(p-start,data.subarray(p+2,p+2+n));
  p+=2+n;
 }
 function label(offset){
  const b=blobs.get(offset);
  requireValid(b?.length>0&&b.length<128,'label');
  return b.toString().replace(/\0$/,'');
 }
 let conf;
 for(let i=0;i<256;i++){
  const name=data.readUInt32BE(2044+4*i);
  const offset=data.readUInt32BE(3068+4*i);
  if(!name&&!offset)continue;
  requireValid(!conf&&name&&offset&&label(name)==='qemu-server.conf'&&blobs.get(offset)?.length>0,'VM config');
  conf=blobs.get(offset);
 }
 requireValid(conf?.length>0,'VM config data');
 const text=conf.toString().replace(/\0$/,'');
 const fields=new Map();
 for(const line of text.split('\n')){
  if(!line||line.startsWith('#'))continue;
  const row=/^(boot|cores|cpu|ide2|memory|meta|name|net[0-9]+|numa|onboot|ostype|scsihw|smbios1|sockets|unused[0-9]+|virtio0|vmgenid): ([^\0\r\n]+)$/.exec(line);
  requireValid(row&&!fields.has(row[1]),'VM field');
  fields.set(row[1],row[2]);
 }
 const value=field=>{
  requireValid(fields.has(field),'VM field');
  return fields.get(field);
 };
 requireValid(value('name')===target.name&&value('net0').split(/[=,]/)[1]?.toLowerCase()===target.mac,'VM identity');
 const [volume,...opts]=value('virtio0').split(',');
 const owner=volume.match(/^[a-zA-Z0-9_-]+:vm-([1-9][0-9]*)-disk-[0-9]+$/);
 const keys=new Set();
 for(const option of opts){
  const row=/^([a-z][a-z0-9_-]*)=([^\s,=]+)$/.exec(option);
  requireValid(row&&!keys.has(row[1])&&!['backup','snapshot','shared','file'].includes(row[1])&&
   (row[1]!=='media'||row[2]==='disk'),'disk config');
  keys.add(row[1]);
 }
 const sizes=opts.filter(v=>v.startsWith('size='));
 const match=sizes[0]?.match(/^size=([1-9][0-9]*)G$/);
 requireValid(owner&&Number.isSafeInteger(target.id)&&String(target.id)===owner[1]&&
  sizes.length===1&&match,'disk config');
 // Never accept a VM configuration that names additional attached storage
 // even if only one device was included in the backup stream.
 requireValid(!fields.has('ide2')||value('ide2')==='none,media=cdrom','attached storage');
 requireValid(data.readUInt32BE(4096)===0,'reserved device');
 let device=0,capacity=0;
 for(let i=1;i<256;i++){
  const offset=4096+32*i,name=data.readUInt32BE(offset);
  if(!name)continue;
  requireValid(!device&&label(name)==='drive-virtio0','disk name');
  device=i;
  capacity=Number(data.readBigUInt64BE(offset+8));
 }
 requireValid(device>0&&capacity===Number(match[1])*1024**3&&capacity<=256*1024**3,'disk size');
 return {device,capacity,uuid:data.subarray(8,24)};
}

export async function auditVma(source,target,consumeCluster){
 const it=source[Symbol.asyncIterator]();
 let chunk=Buffer.alloc(0),pos=0;
 async function take(n,eof=false){
  const result=Buffer.allocUnsafe(n);
  for(let off=0;off<n;){
   if(pos===chunk.length){
    const next=await it.next();
    if(next.done&&eof&&off===0)return null;
    requireValid(!next.done,'truncation');
    chunk=next.value;pos=0;
   }
   const count=chunk.copy(result,off,pos,pos+n-off);
   off+=count;pos+=count;
  }
  return result;
 }
 const prefix=await take(512),length=prefix.readUInt32BE(56);
 requireValid(prefix.readUInt32BE()===0x564d4100&&prefix.readUInt32BE(4)===1&&
  length>=12288&&length<=4*1024**2&&length%512===0,'VMA header');
 const raw=Buffer.concat([prefix,await take(length-512)]);
 prefix.fill(0);
 try{
 const {device,capacity,uuid}=header(raw,target);
 const seen=new Uint8Array(capacity/cluster),scratch=Buffer.alloc(cluster);
 let restored=0,zero=0,boot=false;
 try{
  while(true){
   const extent=await take(512,true);
   if(!extent)break;
   const blocks=extent.readUInt16BE(6);
   requireValid(blocks<=59*16&&extent.readUInt32BE()===0x564d4145&&
    extent.subarray(8,24).equals(uuid),'extent header');
   const body=await take(blocks*sector);
   try{
   const before=restored;
   let used=0;
   for(let i=40;i<512;i+=8){
    const mask=extent.readUInt16BE(i),id=extent[i+3],index=extent.readUInt32BE(i+4);
    if(!id){requireValid(extent.readBigUInt64BE(i)===0n,'empty slot');continue}
    requireValid(id===device&&extent[i+2]===0&&index<seen.length&&!seen[index],'cluster ownership');
    seen[index]=1;restored++;
    if(!mask){zero++;continue}
    if(mask===65535){
     requireValid(used+cluster<=body.length,'cluster length');
     body.copy(scratch,0,used,used+cluster);used+=cluster;
    }else{
     scratch.fill(0);
     for(let j=0;j<16;j++)if(mask&(1<<j)){
      requireValid(used+sector<=body.length,'sector length');
      body.copy(scratch,j*sector,used,used+sector);used+=sector;
     }
    }
    if(index===0)boot=scratch.readUInt16BE(510)===0x55aa;
    if(consumeCluster)await consumeCluster(index*cluster,scratch,mask,sector);
   }
   requireValid(restored>before&&used===body.length,'extent size');
   }finally{body.fill(0)}
  }
  requireValid(restored===seen.length&&boot,'boot sector or disk coverage');
  return {vmIdentityMatched:true,attachedDisks:1,diskGiB:capacity/1024**3,clusters:restored,
   zeroClusters:zero,bootSignature:true,guestRestoreTested:false};
 }finally{scratch.fill(0)}
 }finally{raw.fill(0)}
}
