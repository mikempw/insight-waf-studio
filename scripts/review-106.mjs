// Read-only offline checks. No transport, work directory, receipts or writes.
// Read bounded UTF-8 via stdin so drafts never appear in process arguments.
import {compareWafDraft,wafFixtureRollback} from '../lib/waf-fixture106.mjs';
import {fixedRulePlan,fixedRuleReadback,fixedRuleRestored} from '../lib/fixed-rule106.mjs';
import {parse} from '../public/document.mjs';

async function input(){
 const parts=[];
 let total=0;
 for await(const chunk of process.stdin){
  if((total+=chunk.length)>2**20)throw Error('INPUT_SIZE');
  parts.push(chunk);
 }
 return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts));
}
async function review(){
 const [mode,...extra]=process.argv.slice(2);
 if(extra.length)throw Error('USAGE');
 if(mode==='waf-example')return wafFixtureRollback();
 if(mode==='waf-draft')return compareWafDraft(await input());
 if(mode==='fixed-rule'){
  const record=parse(await input());
  if(!record||typeof record.commands!=='string'||typeof record.before!=='string'||
    !['before,commands','before,commands,post,restored,undo'].includes(Object.keys(record).sort().join(',')))
    throw Error('FIXED_RULE_FIELDS');
  const {commands,before,post,restored,undo}=record;
  const plan=fixedRulePlan(commands,before);
  const {mergeHash,baselineHash,decision,productionApproved,deploymentEnabled,rollbackVerified,applianceVerified}=plan;
  const comparison=Object.hasOwn(record,'post');
  if(comparison){
   fixedRuleReadback(commands,before,post,undo);
   fixedRuleRestored(commands,before,restored,undo);
  }
  return {decision,mergeHash,baselineHash,productionApproved,deploymentEnabled,rollbackVerified,applianceVerified,
   comparison:comparison?'MATCHED_SUPPLIED_LISTINGS':'MODEL_ONLY'};
 }
 throw Error('USAGE');
}
try{
 const result=await review();
 console.log(JSON.stringify(result,null,2));
 if(result.status==='BLOCK')process.exitCode=2;
}catch(error){
 const code=/^(?:USAGE|INPUT_SIZE|(?:FIXED_RULE|WAF)_[A-Z_]{1,48})$/.test(error.message)?error.message:'INVALID_INPUT';
 console.error(code+' · Use waf-example, waf-draft or fixed-rule. See TASK-LIMITS-106.md.');
 process.exitCode=1;
}
