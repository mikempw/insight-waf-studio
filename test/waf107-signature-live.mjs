// Test-only workflow94 operation. Only a fixed new detached policy. No provisioning,
// network service or writes to an original disk. The controller verifies the
// enrolled pair, current grant and isolated copy on every confirmation.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {openGuest} from '../lib/plan-runtime.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const check=ok=>{if(!ok)throw Error('WAF_SIGNATURE_UNCONFIRMED')};
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const version='17.5.1.6',build='0.0.25',modules='asm,ltm';
const body=JSON.stringify({policy:{name:'qa_guard',template:{name:'POLICY_TEMPLATE_RAPID_DEPLOYMENT'},
 enforcementMode:'blocking','signature-settings':{signatureStaging:true},
 'blocking-settings':{violations:[{name:'VIOL_ATTACK_SIGNATURE',alarm:true,block:true,learn:true}]},
 signatures:[{signatureId:200000001,enabled:true,performStaging:false,alarm:true,block:true}]}});
const proposal=hash(body),inverse=hash('delete asm policy /Common/qa_guard');
function exportSource(){
 const source=read('attended-waf-export.sh');
 const position='    return 0\n\ntry:';
 check(hash(source)==='241778aaae383bd940ad139bb6c3db2fe175b5a21aa61a8a5731697ab8ce48e4'&&source.split(position).length===2);
 const projection=String.raw`
    # Inserted in the strict policy export parser after identity, partition
    # and enforcement checks. This file is not a separate executable.
    require(want == "enabled" and mode == "blocking")
    def inline(row):
        return type(row) is dict and "$action" not in row and "$ref" not in row
    def flags(obj,keys):
        if type(obj) is not dict: return "-"
        def value(k):
            if not k in obj: return "M"
            if obj[k] is True: return "T"
            if obj[k] is False: return "F"
            if obj[k]=="true": return "Y"
            if obj[k]=="false": return "N"
            return "X"
        return "".join(value(k) for k in keys.split())
    def focus(rows,key,val):
        if type(rows) is list:
            matches=[r for r in rows if type(r) is dict and str(r.get(key))==val]
            if len(matches)==1: return matches[0]
        return None
    stage = policy.get("signature-settings")
    block = policy.get("blocking-settings")
    vio=focus(block.get("violations"),"name","VIOL_ATTACK_SIGNATURE") if inline(block) else None
    sig=focus(policy.get("signatures"),"signatureId","200000001")
    diagnostic=" ".join(["FIELDS",flags(stage,"signatureStaging"),flags(vio,"alarm block"),flags(sig,"inPolicy performStaging enabled alarm block")])
    def verify(ok):
        if not ok:
            print(diagnostic)
            sys.exit(70)
    verify(inline(stage) and stage.get("signatureStaging") is True)
    blocking = policy.get("blocking-settings")
    verify(inline(blocking) and type(blocking.get("violations")) is list)
    violations = blocking["violations"]
    verify(all(inline(v) for v in violations))
    matches = [v for v in violations if v.get("name") == "VIOL_ATTACK_SIGNATURE"]
    verify(len(matches) == 1 and matches[0].get("block") is True and matches[0].get("alarm") is True)
    overrides = policy.get("signatures")
    verify(type(overrides) is list and all(inline(v) for v in overrides))
    ids = [str(v.get("signatureId")) for v in overrides]
    verify(all(all(c in '0123456789' for c in i) and i.isdigit() and not i.startswith("0") and len(i) <= 10 and int(i) <= 4294967295 for i in ids))
    verify(len(ids) == len(set(ids)) and "200000001" in ids)
    rule = overrides[ids.index("200000001")]
    verify(rule.get("inPolicy") is True or rule.get("inPolicy") == "true")
    verify(rule.get("performStaging") is False)
    verify(all(rule.get(k) is True for k in ("enabled", "alarm", "block")))
`;
 return source.replace(position,()=>projection+position).replace('  44|45|49|', '  70) [[ $marker =~ ^FIELDS[[:space:]][MTFYNX-][[:space:]][MTFYNX-]{1,2}[[:space:]][MTFYNX-]{1,5}$ ]] && echo "$marker";exit 70;;\n  44|45|49|');
}
function section(name,from,to){
 const source=read(name);
 const i=source.indexOf(from),j=source.indexOf(to,i);
 check(i>=0&&j>i&&source.lastIndexOf(from)===i);
 return source.slice(i,j);
}
const interactive=read('../offline/src/interactive.sh')
 .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
 .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
const preamble=section('attended-waf.sh','unset LC_ALL','\nrestore(){');
const recovery=section('waf107-merge.sh','nominal(){','\nfinish(){')
 .replace('seen["asm"]!=1 || seen["ltm"]!=1','seen["asm"]!=1 || seen["ltm"]!=1 || seen["apm"]!=1')
 .replaceAll('sleep 3\n','sleep 3 || return 1\n')
 .replaceAll('sleep 2\n','sleep 2 || return 1\n');
const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
 .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");

const guestBody=[lock,'(',
 "objects=('asm policy /Common/qa_guard')",'detached=yes','declaration='+proposal,
 'payload='+Buffer.from(body).toString('base64'),exportSource(),preamble,
 'reconcile_asm(){ return 1; }',recovery,read('waf107-signature-live.sh'),')'].join('\n');
const probe=read('../offline/src/probe.sh')+'\n'+interactive+'\nexec 3<&0 </dev/null';
export function wafSignatureFixture(){
 check(!arguments.length&&interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  preamble.includes('owned(){')&&preamble.includes('approved(){')&&preamble.includes('readback(){')&&
  recovery.includes('seen["apm"]!=1')&&recovery.includes("interactive_check 'delete asm policy /Common/qa_guard'")&&
  !/load sys config merge file|modify sys provision|delete security bot-defense|publish asm policy|commit_priority|overwrite.*json-file/.test(guestBody)&&
  proposal==='9a3d86161db7dc8a9ab847c31e577dbfacc065404ec391055380640f4a90e95c'&&
  inverse==='2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49');
 return hash(JSON.stringify(['107/isolated-asm-signature',version,build,modules,proposal,inverse,hash(probe),hash(guestBody)]));
}
function reference(ref,slot,copy){
 check(ref&&Object.getPrototypeOf(ref)===Object.prototype);
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(hex)&&same(ref,{
  name:'F5BIGIP'+slot,modules:copy||slot===1?modules:'apm,ltm',target,boot,config,point,running,saved,
  ...copy&&{disposableCopy:true}
 }));
}
export function wafSignatureScope(side,step,ref){
 check(arguments.length===3&&['1','2'].includes(side)&&step==='waf-signature');
 reference(ref,+side,true);
 return hash(JSON.stringify(['107/asm-signature-copy',side,step,ref,wafSignatureFixture()]));
}
export function wafSignatureTarget(grant,side,step){
 check(arguments.length===3&&grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===wafSignatureScope(side,step,ref)&&Array.isArray(references)&&references.length===2);
 reference(references[0],1,false);
 reference(references[1],2,false);
 for(const key of ['target','boot','config','point'])check(references[0][key]!==references[1][key]);
 for(const key of ['boot','config','point'])check(references.every(r=>r[key]!==ref[key]));
 const original=references[+side-1];
 // Slot 1 retains ASM provisioning from its original disk. Slot 2 has
 // a new observed ASM/LTM baseline after separate copy-only provisioning.
 check(ref.target===original.target&&(side==='1'?ref.saved===original.saved:ref.running!==original.running));
 return ref;
}
export function wafSignatureProgram(ref){
 check(arguments.length===1);
 wafSignatureScope(ref.name.slice(-1),'waf-signature',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,guestBody].join('\n');
}
function transport(args,target){
 check(Array.isArray(args)&&typeof args[8]==='string'&&typeof args[4]==='string');
 const address=args[8].slice(5),socket=args[4];
 check(isIPv4(address)&&hash(address)===target&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address]));
 const s=lstatSync(socket);
 check(realpathSync(socket)===socket&&s.isSocket()&&s.uid===process.getuid()&&(s.mode&0o077)===0);
 return [s.dev,s.ino];
}
const used=new Set();
export async function wafSignatureTrial(guest,confirm,reference){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,ref]=structuredClone([guest,reference]),program=wafSignatureProgram(ref);
 const identity=transport(args,ref.target),key=hash(JSON.stringify([ref.target,ref.boot,ref.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,ref],[guest,reference])&&same(identity,transport(args,ref.target)));
 };
 await permit('BEGIN');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  const event=async()=>{
   let message=await next();
   if(typeof message==='string'&&/^FIELDS [MTFYNX-] [MTFYNX-]{1,2} [MTFYNX-]{1,5}$/.test(message)){console.error(message);message=await next()}
   if(typeof message==='string'&&/^HOLD (?:CATALOG_HELPER|JSON_LOAD|VENDOR|IMPORT|INVERSE|EXPORT(?: [0-9]{1,3} [01])?|MODE|EFFECTIVE)$/.test(message))
    console.error('WAF signature',message);
   return message;
  };
  const marker=await event();
  check(typeof marker==='string'&&/^VENDOR [1-9][0-9]{0,14}$/.test(marker));
  await permit('IMPORT');
  child.stdin.write('IMPORT\n');
  check(await event()==='SIGNATURE MATCHED'&&await event()==='INVERSE CLEAN');
  await permit('REMOVE');
  child.stdin.end('REMOVE\n');
  check(await event()==='RESTORED no'&&(await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED no');
  return {result:'OBSERVED',status:'RESTORED',scope:wafSignatureFixture(),version,build,modules,
   family:'waf-signature',method:'tmsh-json-load',proposal,inverse,signatureId:200000001,revision:marker.slice(7),
   installedVendor:true,selectedFieldsVerified:true,staging:false,blockingMode:'enabled',enforcementMode:'blocking',
   effectiveFlagsMatched:true,postStateInverse:'CLEAN',inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,
   offlineRollbackVerified:false,policyContentVerified:false,serviceAttached:false,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [status]=await closed;
  if(status!==0)console.error('WAF signature trial unconfirmed',Number.isInteger(status)?status:'transport');
 }
}
