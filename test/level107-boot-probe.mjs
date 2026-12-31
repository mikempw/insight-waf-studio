// A separate, controller-bound observation of a prepared ASM copy.
// No reboot, save, load or nonempty transaction is issued by this probe.
// Keep the fixed descriptor, raw digests and family inventory private.
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {secondLevelProgram107} from './level107-second.mjs';
import {original107,parseOriginal107,original107Rows} from './original107-diagnostic.mjs';

const check=ok=>{if(!ok)throw Error('LEVEL_PREBOOT_OBSERVATION')};
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function scope(ref,originalSaved){
 check(ref?.name==='F5BIGIP2'&&ref.disposableCopy===true&&ref.modules==='asm,ltm'&&
  same(Reflect.ownKeys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target'])&&
  [ref.boot,ref.config,ref.point,ref.target,ref.running,ref.saved,originalSaved].every(digest)&&ref.saved!==originalSaved);
}
export function levelBootProbe107(ref,originalSaved){
 check(arguments.length===2);
 scope(ref,originalSaved);
 const whole=secondLevelProgram107(ref,originalSaved);
 // Reuse the measured nominal map, boot lock, exact running + saved ASM
 // projection and health checks. Strip the complete commit path.
 const parts=whole.split('\nguard_submission(){');
 check(parts.length===2);
 const services=whole.match(/\nready_services\(\)\{[\s\S]*?\n\}\nsettled\(\)\{/);
 check(services);
 const pre=parts[0].replace(/\ncommit_level\(\) \([\s\S]*?\nexec 3<&0/,'\nexec 3<&0')
  .replace(/^change='modify sys provision asm level minimum'\nrestore='modify sys provision asm level nominal'\n/m,'');
 check(pre.includes('state(){')&&pre.includes('need(pair(files)==stored and sum(count(d) for _,d in files)==1)'));
 // The comparison mask matches exactly one protected top-level field
 // only when a single known Common SSL key carries that field.
 const rows=original107.replace('seen=set()','protected_keys=0\nseen=set()')
  .replace('    fields.add(b"passphrase")',
   '    fields.add(b"passphrase")\n    protected_keys+=1\n    require(re.match(br"^sys file ssl-key /?Common/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}\\.key\\Z",key))')
  .replace('out.write((', 'out.write(("%d\\n"%protected_keys).encode("ascii"))\nout.write((');
 check(rows.includes('protected_keys+=1')&&rows.includes('%protected_keys'));
 const script=[pre,services[0].split('settled(){')[0],
  'state nominal && ready_services && clean || exit 131',rows.trim()+' || exit 132',
  'state nominal && ready_services && clean || exit 133','echo "CONFIRMED $gtm"'].join('\n');
 check(!/\b(?:load|save) sys config|modify sys provision|submit cli transaction(?! validate-only)|\breboot\b|commit_level|guard_submission/i.test(script));
 return script;
}
export function parseLevelBoot107(ref,originalSaved,at,stdout){
 check(arguments.length===4&&typeof stdout==='string'&&stdout.length<=4096&&Number.isSafeInteger(at)&&at>0);
 const script=levelBootProbe107(ref,originalSaved);
 const lines=stdout.split('\n');
 check(lines.pop()===''&&lines.length===original107Rows.length+3);
 const first=lines.shift(),keys=lines.shift(),gtm=lines.pop();
 check(/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(first)&&first.split(' ')[5]===ref.running&&
  /^[01]$/.test(keys)&&/^CONFIRMED (?:[a-f0-9]{64}|ABSENT)$/.test(gtm));
 const rows=parseOriginal107(lines.join('\n')+'\n');
 check(rows.raw===ref.running);
 return {at,ref:structuredClone(ref),probe:hash(script),rows,protectedKeys:Number(keys),
  gtm:gtm.slice(10),prompt:'Active',ready:true,nominal:true};
}
