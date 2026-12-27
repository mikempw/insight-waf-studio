// Discovery, export and server-controlled inactive policy workflows. No caller
// supplied iControl paths, redirects, credential files or general-purpose proxy.
import {describe} from './compatibility.mjs';
import {inventory} from './public/coverage.mjs';
import tls from 'node:tls';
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

const pinError='Certificate verification failed for the saved or approved fingerprint. Check for a certificate change or expiry. Verify any replacement independently before registering it.';
function diagnose(e,step,pinned){
  const code=e.code||'';
  if(/CERT|SELF_SIGNED|ISSUER|VERIFY|PEM/.test(code))
    return ['tls',pinned?pinError:'Certificate verification failed. Check the management certificate name, expiry and trusted PEM chain.'];
  if(/TLS|SSL/.test(code))step='tls';
  if(['ENOTFOUND','EAI_AGAIN','ENODATA'].includes(code))
    return ['host','Studio could not resolve the hostname. Check DNS from the container or use the management IPv4 address.'];
  if(code==='ECONNREFUSED')return ['tcp','TCP 443 refused the connection. Check the management address, HTTPS listener and firewall.'];
  if(['ENETUNREACH','EHOSTUNREACH'].includes(code))step='tcp';
  if(step==='tcp')return [step,'Studio cannot reach management TCP 443. Check routing and firewall rules. On WSL2, if only Docker bridge traffic fails, try the compose.wsl-host.yaml override.'];
  if(step==='tls')return [step,'TCP 443 connected but TLS did not complete. Check the management HTTPS service and TLS 1.2 or later.'];
  if(code==='ABORT_ERR'||code==='ETIMEDOUT')return [step,'BIG-IP timed out during '+(step==='auth'?'sign-in':'the management request')+'. Check iControl REST availability.'];
  return [step,'Connection failed. Check the management network and iControl REST service.'];
}

// This socket only reads the peer certificate. Never write application data or
// pass the socket to the REST client. Authentication always uses a new, verified connection.
function inspectCertificate(p,address){
  return new Promise((resolve,reject)=>{
    let step='tcp',tcpMs;
    const start=performance.now();
    const socket=tls.connect({host:address,port:443,servername:isIPv4(p.tlsName)?undefined:p.tlsName,
      minVersion:'TLSv1.2',ca:p.ca||undefined,rejectUnauthorized:false});
    const timer=setTimeout(()=>socket.destroy(Object.assign(Error(),{code:'ETIMEDOUT'})),8000);
    const fail=e=>reject(Object.assign(e,{step}));
    socket.once('connect',()=>{step='tls';tcpMs=Math.round(performance.now()-start)});
    socket.once('error',fail);
    socket.once('close',()=>{
      clearTimeout(timer);
      fail(Object.assign(Error(),{code:'ECONNRESET'}));
    });
    socket.once('secureConnect',()=>{
      try{
        const cert=socket.getPeerX509Certificate();
        check(cert,'BIG-IP did not present a certificate.');
        const now=Date.now();
        const inDate=cert.validFromDate<=now&&now<=cert.validToDate;
        const fingerprint=cert.fingerprint256;
        const named=!!(isIPv4(p.tlsName)?cert.checkIP(p.tlsName):cert.checkHost(p.tlsName,{subject:'never'}));
        const trusted=inDate&&(p.fingerprint?fingerprint===p.fingerprint:socket.authorized&&named);
        const reason=!inDate?'Certificate expired or not yet valid. Check the appliance certificate and Studio clock.':
          trusted?'':p.fingerprint?pinError:!named?'Certificate name does not match the management identity.':
          'The certificate chain is not trusted by Studio.';
        const commonName=String(cert.toLegacyObject().subject?.CN||'No common name')
          .replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g,'').slice(0,160);
        resolve({pem:cert.toString(),inDate,info:{address,tcpMs,handshakeMs:Math.round(performance.now()-start)-tcpMs,
          commonName,fingerprint,expires:cert.validToDate.toISOString(),
          protocol:socket.getProtocol(),trusted,reason}});
      }catch(e){fail(e)}
      finally{socket.destroy()}
    });
  });
}

function request(p,address,path,auth,body,range){
  const data=range?body:body && Buffer.from(JSON.stringify(body));
  const headers={Accept:'application/json'};
  if(auth)headers['X-F5-Auth-Token']=auth;
  if(data){
    headers['Content-Type']=range?'application/octet-stream':'application/json';
    if(range)headers['Content-Range']=range;
    headers['Content-Length']=data.length;
  }
  // Pin the resolved IPv4 for this session and still verify the TLS identity.
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:p.tlsName,port:443,family:4,
      lookup:(_host,_options,done)=>done(null,address,4),
      ca:p.ca||undefined,minVersion:'TLSv1.2',rejectUnauthorized:true,agent:false,
      ...(p.fingerprint?{allowPartialTrustChain:true,checkServerIdentity:(_host,cert)=>
        cert.fingerprint256===p.fingerprint?undefined:Object.assign(Error(pinError),{code:'CERT_PIN_MISMATCH'})}:{}),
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
        if(status===403&&!auth)return reject(Error('BIG-IP denied sign-in. Check iControl REST access for this account.'));
        if(status===403&&(range||path.includes('/tasks/import-policy')))
          return reject(Error('BIG-IP denied policy creation. Check ASM import permissions in Common.'));
        if(status===403)return reject(Error('BIG-IP denied access. Verify ASM policy, export and signature read permissions.'));
        if(status<200||status>=300)return reject(Object.assign(Error('BIG-IP returned HTTP '+status+'. Check iControl REST and ASM provisioning.'),
          {policyUnavailable:status===400&&path.startsWith(policies+'?')&&path.endsWith('&$skip=0')}));
        try{resolve(JSON.parse(Buffer.concat(chunks).toString()||(range?'{}':'')))}
        catch{reject(Error('Expected a JSON response from the BIG-IP management interface.'))}
      });
    });
    let transport='tcp';
    req.on('socket',socket=>{
      socket.once('connect',()=>{transport='tls'});
      socket.once('secureConnect',()=>{transport=undefined});
    });
    req.on('error',e=>reject(Object.assign(e,{step:transport})));
    req.end(data);
  });
}

async function list(call,strict=false){
  const rows=[],seen=new Set();
  let total;
  for(let i=0;i<20;i++){
    const r=await call(policies+'?$select=id,name,fullPath,partition,enforcementMode&$top=250&$skip='+rows.length);
    check(Array.isArray(r?.items),'BIG-IP returned an unexpected policy list. Check ASM provisioning.');
    if(strict&&r.totalItems!=null){
      total??=Number(r.totalItems);
      check(Number.isSafeInteger(total)&&total===Number(r.totalItems)&&total>=rows.length+r.items.length,
        'Policy inventory changed or is incomplete. Refresh before creating a policy.');
    }
    for(const item of r.items){
      check(validID(item?.id) && !seen.has(item.id) && typeof item.name==='string' && item.name.length<=1024,
        'Incomplete or duplicate policy inventory. Refresh or check the BIG-IP version.');
      if(strict)check(item.name&&(!item.fullPath||item.fullPath==='/'+(item.partition||'Common')+'/'+item.name),
        'Policy inventory has an ambiguous path. Check the partition.');
      seen.add(item.id);
      rows.push({id:item.id,name:item.name,partition:String(item.partition||'Common').slice(0,128),
        mode:['blocking','transparent'].includes(item.enforcementMode)?item.enforcementMode:'unknown'});
    }
    // Never follow nextLink to a supplied origin. Rebuild only our fixed query.
    if(!r.nextLink && !(Number(r.totalItems)>rows.length)){
      check(total===undefined||total===rows.length,'Policy inventory is incomplete.');
      return rows;
    }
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

export function connector({read,write,resolve=resolveHost,send=request,inspect=inspectCertificate}){
  const active=new Map(),previews=new Map();
  let busy=false;
  function prune(){
    for(const [owner,s] of previews)if(s.until<=Date.now())previews.delete(owner);
    for(const [key,s] of active)if(s.until<=Date.now())active.delete(key);
  }
  const keyOf=(owner,id)=>owner+':'+id;
  function summaries(owner){
    prune();
    return read().map(({id,name,host,tlsName,ca,fingerprint})=>({id,name,host,tlsName,customCA:!!ca&&!fingerprint,fingerprint,
      ...(active.get(keyOf(owner,id))?.waf?{waf:'unprovisioned'}:{}),connected:active.has(keyOf(owner,id))}));
  }
  function logout(owner){
    previews.delete(owner);
    for(const [k,s] of active)if(s.owner===owner)active.delete(k);
  }
  async function action(op,b,owner,valid,scope){
    prune();
    check(!busy,'A device operation is in progress. Try again shortly.');
    busy=true;
    let key=keyOf(owner,b.id),step='host',pinned=false;
    try{
      const saved=read().find(x=>x.id===b.id);
      if(op==='connect'||op==='probe'){
        check(!b.id||saved,'Unknown BIG-IP. Refresh the device list.');
        if(op==='probe')previews.delete(owner);
        const p=saved||profile(b);
        if(!saved){
          check(!read().some(x=>x.host===p.host),'This management address is already saved. Select Reconnect.');
          check(read().length<50,'Remove an unused device before adding another.');
        }
        check(op!=='probe'||!['password','token','user','trust'].some(k=>Object.hasOwn(b,k)),'Check the connection without credentials.');
        const address=await resolve(p.host);
        check(valid(),'Studio session expired.');
        step='tls';
        pinned=!!p.fingerprint;
        if(pinned)check(p.ca&&new X509Certificate(p.ca).fingerprint256===p.fingerprint,pinError);
        if(op==='probe'){
          const {info,inDate,pem}=await inspect(p,address);
          check(valid(),'Studio session expired.');
          if(!saved&&!p.ca&&inDate&&!info.trusted){
            const ticket=randomUUID();
            previews.set(owner,{ticket,address,host:p.host,tlsName:p.tlsName,pem,
              fingerprint:info.fingerprint,until:Date.now()+120000});
            return {certificate:info,ticket};
          }
          return {certificate:info};
        }
        if(b.trust!==undefined){
          const preview=previews.get(owner);
          previews.delete(owner);
          check(!saved&&!p.ca&&preview&&preview.until>Date.now()&&preview.host===p.host&&
            preview.tlsName===p.tlsName&&preview.address===address&&preview.ticket===b.trust?.ticket&&
            preview.fingerprint===b.trust?.fingerprint,'Certificate confirmation expired or changed. Check the connection again.');
          p.ca=preview.pem;
          p.fingerprint=preview.fingerprint;
          pinned=true;
        }
        check(valid(),'Studio session expired.');
        step='auth';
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
        const call=(path,body,range)=>send(p,address,path,token,body,range);
        step='policies';
        let rows,waf;
        try{rows=await list(call)}
        catch(e){
          // A 400 alone cannot distinguish an unprovisioned module from a
          // broken inventory request. Require a fresh positive device answer.
          if(!e.policyUnavailable||!valid()||until<=Date.now())throw e;
          const asm=await call('/mgmt/tm/sys/provision/asm');
          if(asm?.name!=='asm'||asm.level!=='none')throw e;
          waf='unprovisioned';
          rows=[];
        }
        check(valid() && until>Date.now(),'Session expired. Sign in again.');
        const id=saved?.id||randomUUID();
        if(!saved)write([...read(),{id,...p}]);
        key=keyOf(owner,id);
        active.set(key,{id,owner,until,call,rows,address,waf});
        return {id,rows,...(waf?{waf}:{})};
      }
      pinned=!!saved?.fingerprint;
      check(saved,'Device no longer saved. Refresh the page.');
      if(op==='forget'){
        write(read().filter(x=>x.id!==b.id));
        for(const [k,s] of active)if(s.id===b.id)active.delete(k);
        return {ok:true};
      }
      if(op==='disconnect'){active.delete(key);return {ok:true}}
      const session=active.get(key);
      check(session,'Reconnect to the BIG-IP to read policies.');
      if(session.waf){
        if(op==='list')return {rows:[],waf:session.waf};
        check(op==='compatibility','ASM is not provisioned. Reconnect after provisioning to use WAF policies.');
      }
      if(['create-preview','create-inactive','history','checkpoint','update-preview','update-inactive'].includes(op)){
        check(typeof scope==='function','Inactive policy creation is disabled.');
        const live=()=>valid()&&active.get(key)===session&&session.until>Date.now();
        const call=async(...args)=>{
          check(live(),'Device session expired. Reconnect and review again.');
          const result=await session.call(...args);
          check(live(),'Device session changed. Check the policy list before retrying.');
          return result;
        };
        const refresh=async()=>session.rows=await list(call,true);
        return await scope({session,call,refresh,saved});
      }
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
        return {summary:{...summary,checkedAt:Date.now(),...(session.waf?
          {waf:session.waf,policies:null,creation:null,schema:null,singleCandidate:false}:{policies:session.rows.length})}};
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
      return {...result,original:session.lastExport?.original};
    }catch(e){
      if(e.expired)active.delete(key);
      step=e.step||(e.expired?'auth':step);
      const [stage,message]=e.code?diagnose(e,step,pinned):[step,e.message];
      if(stage==='tls'&&pinned&&e.code)active.delete(key);
      throw Object.assign(e.code?Error(message):e,{step:stage});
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
