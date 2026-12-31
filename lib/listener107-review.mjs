// Row 29. Offline controller consistency check only. This is deliberately
// separate from compileProposal, the plan journal and the live tool registry.
// A single original/changed pair cannot represent the intervening commits.
// A test of forward+inverse in one transaction failed on both copies.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {listener107,listener107Review} from '../public/listener-scope107.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const check=ok=>{if(!ok)throw Error('LISTENER_SCOPE')};
const proposal='3757545105bf0a797a7f87503ae31f593375bd03b206937bb2ef7309b4b9cc70';
const inverse='da4e513a91229ee3fe44a58136d9debc4b48496ed2e9fd4f063d3316a9652ae0';
const labels=['EMPTY','NET','POOL','LIVE'];

// Only accept the exact ordered service and its complete dependency-ordered
// inverse. Do not accept a completed stage, inventory or verdict as input.
// Hashes describe expected batches, never observations or receipts.
export function reviewListener107(request){
 check(arguments.length===1&&request!==null&&typeof request==='object'&&
  same(Reflect.ownKeys(request).sort(),['change','undo']));
 const {change,undo}=request;
 check(typeof change==='string'&&typeof undo==='string'&&change.length<=4096&&undo.length<=1024&&
  hash(change)===proposal&&hash(undo)===inverse);
 const commands=change.split('\n'),reverse=undo.split('\n');
 check(commands.length===6&&reverse.length===6&&
  same(listener107,{family:'listener',id:'studio-listener107',commands,change,undo}));
 const stages=[];
 for(let i=0;i<3;i++){
  const n=2*i;
  // Check each browser projection against the independent full-plan pins.
  // Never offer a partial group as a separate deployment or rollback.
  const preview=listener107Review(i+1);
  check(preview.status==='MODEL_ONLY'&&preview.rollbackVerified===false&&preview.deploymentEnabled===false&&
   preview.change===commands.slice(0,n+2).join('\n')&&preview.undo===reverse.slice(4-n).join('\n'));
  stages.push(Object.freeze({
   from:labels[i],to:labels[i+1],
   forward:hash(commands.slice(n,n+2).join('\n')),
   remove:hash(reverse.slice(4-n,6-n).join('\n')),
   undoThroughBaseline:hash(preview.undo)
  }));
 }
 return Object.freeze({family:'listener',version:'17.5.1.6',build:'0.0.25',modules:'gtm,ltm',proposal,inverse,
  status:'MODEL_ONLY',stages:Object.freeze(stages),requiredRollback:Object.freeze(['LIVE','POOL','NET','EMPTY']),
  requiredChecks:Object.freeze([
   'ISOLATED_STANDALONE','NETWORK_BASELINE','JOURNAL_EACH_PAIR','VALIDATE_EACH_POST_STATE_INVERSE',
   'SAVED_BASE_AND_LTM_UNCHANGED','GTM_AUTOSAVE_SETTLED_AND_RESTORED','ISOLATED_DNS_BEFORE_ACTIVE_AFTER'
  ]),
  rollbackVerified:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false});
}
