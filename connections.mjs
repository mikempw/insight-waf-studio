// Read-only policy discovery and export. No general-purpose proxy, redirects,
// staging methods, credential files or caller-controlled iControl paths.
import {describe} from './compatibility.mjs';
import {inventory} from './public/coverage.mjs';
import https from 'node:https';
import {lookup} from 'node:dns/promises';
import {isIPv4} from 'node:net';
import {randomUUID,X509Certificate,createHash} from 'node:crypto';
import {setTimeout as sleep} from 'node:timers/promises';
import {check} from './public/policy.mjs';

const policies='/mgmt/tm/asm/policies';
const task='/mgmt/tm/asm/tasks/export-policy';
const validID=x=>typeof x==='string' && /^[A-Za-z0-9_-]{1,160}$/.test(x);
const validToken=x=>typeof x==='string' && /^[!-~]{1,4096}$/.test(x);
const MiB=1024*1024;
function validHost(host) {
  return isIPv4(host) || (host.length<=253 && /[a-z]/.test(host) &&
    host.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)));
}
export function profile(b){
  check(typeof b.host==='string','Enter a BIG-IP management address.');
  const host=b.host.trim().toLowerCase().replace(/^https:\/\//,'').replace(/(:443)?\/?$/,'');
  check(validHost(host),'Enter only the management hostname or IPv4 address. Studio uses HTTPS on port 443.');
  const name=(b.name||host).trim();
  check(name.length>0 && name.length<=253 && !/[\x00-\x1f]/.test(name),'Check the device name.');
  const tlsName=(b.tlsName||host).trim().toLowerCase();
  check(validHost(tlsName) && (tlsName===host || (isIPv4(host)&&!isIPv4(tlsName))),
    'A certificate DNS name override requires an IPv4 management address.');
  let ca='';
  if(b.ca){
    check(typeof b.ca==='string' && b.ca.length<=49152 && !/PRIVATE KEY/.test(b.ca),
      'Choose a PEM certificate bundle up to 48 KiB without private keys.');
    const re=/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
    const blocks=b.ca.match(re);
    check(blocks && !b.ca.replace(re,'').trim(),'Select a PEM certificate or CA chain.');
    try{ ca=blocks.map(x=>new X509Certificate(x).toString()).join('\n') }
    catch{throw Error('The selected certificate is not valid PEM.')}
  }
  return {name,host,tlsName,ca};
}

export async function resolveHost(host,resolve=lookup){
  const {address}=isIPv4(host)?{address:host}:await resolve(host,{family:4});
  const [a,b]=address.split('.').map(Number);
  check(isIPv4(address) && a>0 && a!==127 && a<224 && !(a===169 && b===254) &&
    address!=='168.63.129.16' && address!=='100.100.100.200',
    'Use a routable BIG-IP management address. Localhost, link-local and metadata addresses are blocked.');
  return address;
}

function failure(e){
  const code=e.code||'';
  if(/CERT|TLS|SELF_SIGNED|ISSUER|VERIFY|SSL|PEM/.test(code))
    return 'Certificate verification failed. Check the management certificate DNS name, expiry and trusted PEM chain.';
  if(['ENOTFOUND','EAI_AGAIN','ENODATA'].includes(code))
    return 'Docker could not resolve the hostname. Try the management IPv4 address and certificate DNS name.';
  if(code==='ABORT_ERR'||code==='ETIMEDOUT')return 'BIG-IP timed out. Check the management network and retry.';
  return 'Connection failed. Check Docker routing and management HTTPS on TCP 443.';
}

function request(p,address,path,auth,body){
  const data=body && Buffer.from(JSON.stringify(body));
  const headers={Accept:'application/json'};
  if(auth)headers['X-F5-Auth-Token']=auth;
  if(data){
    headers['Content-Type']='application/json';
    headers['Content-Length']=data.length;
  }
  // Pin the resolved IPv4 for this session and still verify the TLS identity.
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:p.tlsName,port:443,family:4,
      lookup:(_host,_options,done)=>done(null,address,4),
      ca:p.ca||undefined,minVersion:'TLSv1.2',rejectUnauthorized:true,agent:false,
      method:data?'POST':'GET',headers,path,signal:AbortSignal.timeout(15000)},res=>{
      const chunks=[];
      let bytes=0;
      const limit=path.startsWith(task)?24*MiB:2*MiB;
      res.on('error',reject);
      res.on('data',chunk=>{
        if((bytes+=chunk.length)>limit){reject(Error('BIG-IP response too large. Use BIG-IP import with a file.'));res.destroy()}
        else chunks.push(chunk);
      });
      res.on('end',()=>{
        const status=res.statusCode;
        if(status===401)return reject(Object.assign(Error(auth?'BIG-IP token expired or invalid. Reconnect to the device.':'BIG-IP sign-in failed. Check your local account or use an iControl REST token.'),{expired:true}));
        if(status===403)return reject(Error('BIG-IP denied access. Verify ASM policy, export and signature read permissions.'));
        if(status<200||status>=300)return reject(Error('BIG-IP returned HTTP '+status+'. Check iControl REST and ASM provisioning.'));
        try{resolve(JSON.parse(Buffer.concat(chunks).toString()))}
        catch{reject(Error('Expected a JSON response from the BIG-IP management interface.'))}
      });
    });
    req.on('error',reject);
    req.end(data);
  });
}

async function list(call){
  const rows=[],seen=new Set();
  for(let i=0;i<20;i++){
    const r=await call(policies+'?$select=id,name,fullPath,partition,enforcementMode&$top=250&$skip='+rows.length);
    check(Array.isArray(r?.items),'BIG-IP returned an unexpected policy list. Check ASM provisioning.');
    for(const item of r.items){
      check(validID(item?.id) && !seen.has(item.id) && typeof item.name==='string' && item.name.length<=1024,
        'Incomplete or duplicate policy inventory. Refresh or check the BIG-IP version.');
      seen.add(item.id);
      rows.push({id:item.id,name:item.name,partition:String(item.partition||'Common').slice(0,128),
        mode:['blocking','transparent'].includes(item.enforcementMode)?item.enforcementMode:'unknown'});
    }
    // Never follow nextLink to a supplied origin. Rebuild only our fixed query.
    if(!r.nextLink && !(Number(r.totalItems)>rows.length))return rows;
    if(!r.items.length)break;
  }
  throw Error('Only partial inventory was available. Check pagination or use a file export.');
}

export async function exportCopy(call,id,format){
  check(validID(id),'Invalid policy ID.');
  check(['xml','json'].includes(format),'Select XML or JSON.');
  let r=await call(task,{policyReference:{link:'https://localhost'+policies+'/'+id},inline:true,format,minimal:false});
  const job=r?.id;
  check(validID(job),'Invalid export task ID.');
  const end=Date.now()+60000;
  while(r.status!=='COMPLETED'){
    check(['NEW','RUNNING','STARTED','PENDING','IN_PROGRESS','CREATED','QUEUED'].includes(r.status),
      'BIG-IP export failed. Try the other format or use BIG-IP import with a file.');
    check(Date.now()<end,'Export timed out. Check the task on BIG-IP.');
    await sleep(500);
    r=await call(task+'/'+job);
    check(r?.id===job,'Unexpected export task response.');
  }
  check(!r.error && !r.result?.error&&![r.warnings,r.result?.warnings].some(w=>Array.isArray(w)?w.length:!!w),
    'BIG-IP reported an export error or warning.');
  let raw=r.result?.file??r.file;
  check(typeof raw==='string' && raw.length>0,'No inline export returned. Try XML or export the policy from BIG-IP.');
  if([r.isBase64,r.result?.isBase64].some(x=>x===true||x==='true')){
    const buf=Buffer.from(raw,'base64');
    check(buf.toString('base64').replace(/=+$/,'')===raw.replace(/\s/g,'').replace(/=+$/,''),'Invalid export encoding.');
    raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buf);
  }
  check(Buffer.byteLength(raw)<=16*MiB && !raw.includes('\0') && /^[<{]/.test(raw.trimStart()),
    'Unsupported export. Choose readable XML or declarative JSON up to 16 MiB.');
  return {raw};
}

async function signaturePages(call,path,accept){
  let count=0,total;
  for(let i=0;i<200;i++){
    const page=await call(path+'?$top=100&$skip='+count);
    check(Array.isArray(page?.items)&&page.items.length<=100,'Unexpected signature page.');
    const size=page.totalItems;
    check((typeof size==='number'||typeof size==='string')&&/^\d+$/.test(String(size))&&Number(size)<=20000,
      'Missing inventory total or more than 20,000 records. Check BIG-IP compatibility.');
    total??=Number(size);
    check(total===Number(size)&&count+page.items.length<=total,'Signature inventory changed. Retry the review.');
    for(const item of page.items)accept(item);
    count+=page.items.length;
    if(count===total&&!page.nextLink)return;
    if(!page.items.length||count===total)break;
  }
  throw Error('Incomplete signature inventory. Retry before relying on the result.');
}

async function signatureReport(session,policy,scope,valid){
  const path=policies+'/'+policy.id,end=Date.now()+120000;
  function available(){
    check(valid()&&Date.now()<session.until&&Date.now()<end,'Review timed out or session expired. Reconnect and retry.');
  }
  async function call(url){
    available();const response=await session.call(url);available();return response;
  }
  async function metadata(){
    const p=await call(path);
    check(p?.id===policy.id&&p.name===policy.name&&(p.partition??policy.partition)===policy.partition,'Selected policy identity changed. Reopen it.');
    return {mode:['transparent','blocking'].includes(p.enforcementMode)?p.enforcementMode:'unknown',
      active:typeof p.active==='boolean'?p.active:null,pending:typeof p.isModified==='boolean'?p.isModified:null,
      revision:p.generation??p.lastUpdateMicros??null};
  }
  const before=await metadata();
  const index=inventory(scope.cves,scope.mappings);
  await signaturePages(call,'/mgmt/tm/asm/signatures',index.catalog);
  await signaturePages(call,path+'/signatures',index.policy);
  const after=await metadata();
  check(JSON.stringify(before)===JSON.stringify(after),'Policy changed during review. Reopen the policy.');
  const {mode,active,pending,revision}=after;
  const result={...index.finish(),mode,active,pending:revision===null?null:pending,checkedAt:Date.now(),
    application:scope.application,deployment:scope.deployment,reviewDigest:scope.reviewDigest,
    policy:policy.name,partition:policy.partition,original:session.lastExport.original};
  return {...result,evidence:createHash('sha256').update(JSON.stringify(result)).digest('hex'),count:result.matches.length};
}

export function connector({read,write,resolve=resolveHost,send=request}){
  const active=new Map();
  let busy=false;
  function prune(){
    for(const [key,s] of active)if(s.until<=Date.now())active.delete(key);
  }
  const keyOf=(owner,id)=>owner+':'+id;
  function summaries(owner){
    prune();
    return read().map(({id,name,host,tlsName,ca})=>({id,name,host,tlsName,customCA:!!ca,
      connected:active.has(keyOf(owner,id))}));
  }
  function logout(owner){
    for(const [k,s] of active)if(s.owner===owner)active.delete(k);
  }
  async function action(op,b,owner,valid,scope){
    prune();
    check(!busy,'A device operation is in progress. Try again shortly.');
    busy=true;
    let key=keyOf(owner,b.id);
    try{
      const saved=read().find(x=>x.id===b.id);
      if(op==='connect'){
        check(!b.id||saved,'Unknown BIG-IP. Refresh the device list.');
        const p=saved||profile(b);
        if(!saved){
          check(!read().some(x=>x.host===p.host),'This management address is already saved. Select Reconnect.');
          check(read().length<50,'Remove an unused device before adding another.');
        }
        const address=await resolve(p.host);
        let token=b.token,ttl=1200;
        if(!token){
          check(typeof b.user==='string' && b.user.trim() && b.user.length<=256 &&
            typeof b.password==='string' && b.password.length>0 && b.password.length<=4096,
            'Enter a BIG-IP username and password or an iControl REST token.');
          const login=await send(p,address,'/mgmt/shared/authn/login',null,
            {username:b.user.trim(),password:b.password,loginProviderName:'tmos'});
          token=login?.token?.token;
          ttl=Number(login?.token?.timeout)||ttl;
        }
        check(validToken(token),'No valid BIG-IP token. Check the login method.');
        const until=Date.now()+Math.max(1,Math.min(36000,ttl))*1000;
        const call=(path,body)=>send(p,address,path,token,body);
        const rows=await list(call);
        check(valid() && until>Date.now(),'Session expired. Sign in again.');
        const id=saved?.id||randomUUID();
        if(!saved)write([...read(),{id,...p}]);
        key=keyOf(owner,id);
        active.set(key,{id,owner,until,call,rows,address});
        return {id,rows};
      }
      check(saved,'Device no longer saved. Refresh the page.');
      if(op==='forget'){
        write(read().filter(x=>x.id!==b.id));
        for(const [k,s] of active)if(s.id===b.id)active.delete(k);
        return {ok:true};
      }
      if(op==='disconnect'){active.delete(key);return {ok:true}}
      const session=active.get(key);
      check(session,'Reconnect to the BIG-IP to read policies.');
      if(op==='list'){
        const rows=await list(session.call);
        check(valid(),'Studio session expired.');
        session.rows=rows;
        return {rows};
      }
      if(op==='compatibility'){
        const summary=await describe(async path=>{
          check(valid()&&active.get(key)===session&&Date.now()<session.until,'Session expired. Reconnect.');
          return session.call(path);
        });
        check(valid()&&active.get(key)===session&&Date.now()<session.until,'Session expired. Reconnect.');
        return {summary:{...summary,policies:session.rows.length,checkedAt:Date.now()}};
      }
      if(op==='coverage'){
        const policy=session.rows.find(x=>x.id===b.policy);
        check(scope&&policy&&session.lastExport?.policy===policy.id&&session.lastExport.original===b.original,
          'Open a current JSON export from this BIG-IP in the same session before reviewing signatures.');
        return await signatureReport(session,policy,scope,()=>valid()&&active.get(key)===session);
      }
      check(op==='export' && session.rows.some(x=>x.id===b.policy),'Select a policy from this device.');
      const result=await exportCopy(session.call,b.policy,b.format);
      check(valid(),'Studio session expired.');
      session.lastExport=b.format==='json'?{ip:session.address,policy:b.policy,
        original:createHash('sha256').update(result.raw).digest('hex')}:null;
      return result;
    }catch(e){
      if(e.expired)active.delete(key);
      if(e.code)throw Error(failure(e));
      throw e;
    }finally{busy=false}
  }
  function match(owner,original,ip){
    prune();
    for(const s of active.values())if(s.owner===owner&&s.lastExport?.original===original&&s.address===ip)return s.lastExport;
  }
  return {action,summaries,logout,prune,match};
}

// In restricted mode, bind both the management identity and its resolved
// destination before credentials are sent. TLS verification is still required.
export function restrictedResolver(entries,resolve=resolveHost){
  check(Array.isArray(entries)&&entries.length>0&&entries.length<=500,'Configure 1–500 management destinations.');
  const hosts=new Map();
  for(const entry of entries){
    check(typeof entry?.host==='string'&&validHost(entry.host)&&!hosts.has(entry.host)&&
      Array.isArray(entry.addresses)&&entry.addresses.length>0&&entry.addresses.every(ip=>typeof ip==='string'&&isIPv4(ip)),
      'Use unique lowercase hostnames and explicit IPv4 addresses.');
    hosts.set(entry.host,new Set(entry.addresses));
  }
  return async host=>{
    const allowed=hosts.get(host);
    check(allowed,'This management host is outside the configured inventory.');
    const ip=await resolve(host);
    check(allowed.has(ip),'The management address does not match the approved inventory.');
    return ip;
  };
}
