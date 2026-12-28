// Synthetic TMOS command output only. No connection to Studio or a device.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {emptyRow,emptyQualify,emptyReadback,emptyRestored} from '../lib/empty-model106.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const helper=readFileSync(new URL('../lib/empty-inventory106.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const program=[helper,
 'tmsh(){',
 ' case "$*" in',
 "  '-q list auth partition default-route-domain') [[ $KIND = 'auth partition' ]] || return 2 ;;",
 "  '-q -c cd /; list cm device-group recursive devices type') [[ $KIND = 'cm device-group' ]] || return 2 ;;",
 "  '-q -c cd /; list cm traffic-group recursive description ha-order') [[ $KIND = 'cm traffic-group' ]] || return 2 ;;",
 "  '-q -c cd /; list sys folder recursive')",
 "   [[ $KIND = 'auth partition' ]] || return 2",
 '   printf "%s" "$FOLDERS"; return "$FOLDER_STATUS" ;;',
 '  *) return 3 ;;',
 ' esac',
 ' printf "%s" "$LISTING"; return "$STATUS_CODE"',
 '}',
 'empty_inventory "$KIND" "$OBJECT"'
].join('\n');
function project(row,listing,folders='',failure=false,status=0,folderStatus=0){
 const result=spawnSync(bash,['--noprofile','--norc','-c',program],{
  env:{...process.env,KIND:row.kind,OBJECT:row.object,LISTING:listing,FOLDERS:folders,
   STATUS_CODE:String(status),FOLDER_STATUS:String(folderStatus)},encoding:'utf8',timeout:15000});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 assert.equal(result.status,failure?1:0,JSON.stringify({listing,folders,output:result.stdout}));
 if(failure)assert.equal(result.stdout,'');
 return result.stdout;
}
const stanza=(key,...lines)=>key+' {\n    '+lines.join('\n    ')+'\n}\n';
const tenant=emptyRow('create auth partition qa_studio');
const device=emptyRow('create cm device-group /Common/qa_group type sync-only');
const traffic=emptyRow('create cm traffic-group /Common/qa_group description qa');
const part=name=>stanza('auth partition '+name,'default-route-domain 0');
const folder=name=>stanza('sys folder '+name,'device-group none','inherited-devicegroup true',
 'inherited-traffic-group true','traffic-group Common/traffic-group-1');
const dg=name=>stanza('cm device-group Common/'+name,'devices {','    Common/local.invalid { }','}','type sync-only');
const tg=name=>stanza('cm traffic-group Common/'+name,'description none','ha-order none');
const systemFolder=folder('/').replaceAll('true','false');
const auth=part('Common'),root=systemFolder+folder('Common')+folder('Common/Drafts'),tenantFolder=folder('qa_studio');
const dgBase=dg('device_trust_group')+dg('gtm');
const dgMore=dg('datasync-global-dg')+dg('datasync-device-sample-dg');
const tgBase=tg('traffic-group-local-only')+tg('traffic-group-1');
const dgNew=stanza('cm device-group Common/qa_group','devices none','type sync-only');
const tgNew=stanza('cm traffic-group Common/qa_group','description qa','ha-order none');

for(const [row,raw,added,folders='',created=''] of [
 [tenant,auth,part('qa_studio'),root,tenantFolder],
 [device,dgBase,dgNew],
 [device,dgBase+dgMore,dgNew.replace('devices none','devices { }')],
 [traffic,tgBase,tgNew]
])test('Synthetic inventory, exact readback and restoration of '+row.kind+' ('+raw.length+' bytes)',{skip},()=>{
 const before=project(row,raw,folders);
 const after=project(row,raw+added,folders+created);
 assert.doesNotMatch(after,/local\.invalid|sys folder|devices |ha-order/);
 for(const module of ['asm','apm']){
  const levels='sys provision ltm { level nominal }\nsys provision '+module+' { level nominal }\n';
  const [undo]=emptyQualify([row],levels+before);
  assert.equal(emptyReadback(row,levels+after,undo,levels+before),true);
  assert.equal(emptyRestored(row,levels+before,levels+before),true);
  assert.throws(()=>emptyQualify([row],levels+after),/EMPTY_EXISTS/);
 }
});

test('Partition and folder must appear together with exact inheritance and no nested collisions',{skip},()=>{
 const post=auth+part('qa_studio');
 for(const [a,f] of [[auth,root+tenantFolder],[post,root],[post,tenantFolder],[auth,''],
  [auth,folder('Common')],[auth,systemFolder],[auth,root.replace('false','true')],
  [post,root+folder('QA_STUDIO')],[post,root+tenantFolder+folder('qa_studio/child')],
  [post,root+tenantFolder+tenantFolder],[auth,root+folder('/qa_studio')],
  [post,root+tenantFolder.replace('none','Common/existing')],
  [post,root+tenantFolder.replace('true','false')],[post,root+tenantFolder.replace('group-1','other')],
  [post,root+tenantFolder.replace('    device','    description extra\n    device')],
  [post.replaceAll('domain 0','domain 3'),root+tenantFolder],[auth+part('other'),root+folder('other')]])
  project(tenant,a,f,true);
 project(tenant,auth,root,true,0,1);
});

test('Reject target members, inconsistent stock devices and ambiguous CM names',{skip},()=>{
 for(const raw of [dgBase+dg('qa_group'),dgBase+dgNew.replace('sync-only','sync-failover'),
  dgBase+dgNew.replace('devices none','devices none\n    devices none'),
  dgBase+dgNew.replace('qa_group','QA_GROUP'),dgBase+dg('other'),
  dgBase+dgNew+dgNew.replace('Common/','/Common/'),dgBase.replace('local.invalid','peer.invalid'),
  dgBase.replace('local.invalid { }','local.invalid { }\n        Common/peer.invalid { }'),
  dgBase.replace('sync-only','sync-failover'),dg('gtm')])project(device,raw,'',true);
 for(const raw of [tgBase+tgNew.replace('ha-order none','ha-order { Common/local.invalid }'),
  tgBase+tgNew.replace('qa\n','extra\n'),tgBase+tgNew.replace('ha-order','auto-failback enabled\n    ha-order'),
  tgBase.replace('ha-order none','ha-order { Common/local.invalid }'),tgBase+tg('other')])
  project(traffic,raw,'',true);
});

test('Truncations, partial reads, diagnostics and noncanonical operands never emit inventory',{skip},()=>{
 for(const row of [{...device,object:'/Common/gtm'},{...device,object:'/Common/datasync-device-x-dg'},
  {...device,object:'qa_group'},{...device,object:'/Common/qa_group; list'},
  {...device,kind:'unknown'}, {...traffic,object:'/Common/traffic-group-local-only'}])
  project(row,row.kind===traffic.kind?tgBase:dgBase,'',true);
 for(const raw of ['',dgBase.slice(0,-2),dgBase.slice(0,-1),dgBase+'unexpected\n',dgBase+'STUDIO_END\n',
  dgBase+dgNew.slice(0,-2),dgBase+dgNew+dgNew])project(device,raw,'',true);
 project(device,dgBase,'',true,2);
 project(tenant,auth,root,true,2);
});
