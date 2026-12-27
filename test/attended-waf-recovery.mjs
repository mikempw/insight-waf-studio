// Recovery only for a confirmed residual profile from an interrupted
// attended test. Never delete a BOT object or accept arbitrary names.
import {existsSync,readFileSync} from 'node:fs';
import {once} from 'node:events';
import {isDeepStrictEqual as same} from 'node:util';
import {openGuest} from '../lib/plan-runtime.mjs';
import {sha,protectedFile} from '../lib/rc88-saved-config.mjs';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {guardPreflight,wafScope} from './attended-waf.mjs';
import {explicitScope} from './attended-waf-explicit.mjs';

const check=x=>{if(!x)throw Error('Residual profile recovery unconfirmed')};
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
export function interrupted(root,grant){
 const {prior,dirty}=grant.cleanup;
 const ref=grant.references[0],hash=sha(JSON.stringify(prior));
 check(grant.scope==='waf94'&&prior.scope==='waf94'&&!prior.cleanup&&prior.issued<grant.issued&&
  same(prior.references,grant.references)&&prior.wizardFixture===explicitScope&&
  typeof dirty==='string'&&/^[a-f0-9]{64}$/.test(dirty)&&dirty!==ref.running);
 const prefix=root+'/trial-'+hash+'-guard-';
 const record=JSON.parse(protectedFile(prefix+'intent.json',8192));
 validateTrialGrant('waf94',prior,grant.binding,record.at);
 check(!existsSync(prefix+'result.json')&&record.at<grant.issued&&
  same(record.value,{step:'guard',fixture:wafScope,explicitScope,side:'1'}));
 return dirty;
}
export async function recoverProfile(guest,confirm,ref,dirty){
 const {running,boot,saved}=ref;
 check(ref.name==='F5BIGIP1'&&ref.modules==='asm,ltm'&&
  [dirty,running,boot,saved].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)));
 await guardPreflight();
 const source=read('rc46-lab.sh'),start=source.indexOf('reconcile_asm(){'),end=source.indexOf('cleanup(){',start);
 check(start>0&&end>start);
 const cmd=[read('../offline/src/probe.sh'),'exec </dev/null','boot='+boot,read('../lib/live-guard.sh'),
  'unset LC_ALL','objects=("asm policy /Common/qa_guard")',
  'same(){ [[ "$(snapshot)" = "$1" ]]; }',
  'expected=$(snapshot) || exit 70',
  '[[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone '+dirty+' "* ]] || exit 71',
  'first=${expected/'+dirty+'/'+running+'}',
  'unchanged(){ [[ "$(sha256sum /config/bigip.conf /config/bigip_base.conf|digest)" = "'+saved+'" ]]; }',
  'baseline(){ unchanged && same "$first"; }',
  source.slice(start,end),'unchanged && guard_submission || exit 72',
  'reconcile_asm >/dev/null && sleep 4 && baseline || exit 73'].join('\n');
 await confirm();
 const child=openGuest(guest,cmd),closed=once(child,'close');
 child.stdout.resume();
 child.stdin.end();
 const [code]=await closed;
 if(code!==0)console.error('WAF recovery exit',code);
 check(code===0);
 await confirm();
 return {result:'OBSERVED',cleanup:true,status:'CLEANUP_ONLY',productionApproved:false,deploymentEnabled:false};
}
