// Offline builder only. No CLI, SSH, transport, commit or automatic setup.
// A supervisor must independently authorize the copy, pin the scope and
// confirm ownership, management isolation and the selected baseline before
// each CHECK. A retained object must already exist on that isolated copy.
import {createHash} from 'node:crypto';
import {surveyProgram,vectors} from './module106-survey.mjs';

const check=ok=>{if(!ok)throw Error('MODULE_DIAGNOSTIC_SCOPE')};
const sha=s=>createHash('sha256').update(s).digest('hex');
const families=['cache','resolver','app'];
const fields=['description Regional','description Regional','template none'];
const modules='afm,asm,avr,gtm,ltm';
function definition(family,state){
 const index=families.indexOf(family);
 check(index>=0&&['empty','retained'].includes(state));
 const [,create,remove]=vectors().find(([id])=>id===family);
 check(create.length===1&&remove.length===1);
 const [,kind,name]=/^delete (ltm dns cache transparent|ltm dns cache resolver|sys application service) \/Common\/(studio_cache|studio_resolver|qa_app)$/.exec(remove[0])??[];
 check(kind&&create[0]==='create '+kind+' /Common/'+name+' '+fields[index]);
 const local=cmd=>cmd.replace('/Common/','');
 const [c]=create,[d]=remove;
 // Change one spelling at a time. Relative names are scoped by the pinned
 // interactive prompt in validatedProbe(), which requires /Common.
 const rows=state==='retained'?[
  ['existing-absolute',d],['existing-relative',local(d)]
 ]:[
  ['absent-absolute',d],['absent-relative',local(d)],
  ['create-absolute',c],['create-relative',local(c)],
  ['absolute-absolute',c,d],['absolute-relative',c,local(d)],
  ['relative-absolute',local(c),d],['relative-relative',local(c),local(d)]
 ];
 const cases=rows.map(([suffix,...commands])=>({id:family+'-'+suffix,commands}));
 return {kind,name,fields:fields[index],cases};
}
export function diagnosticVectors(family,state){
 check(arguments.length===2);
 return definition(family,state).cases;
}
export function diagnosticScope(family,state){
 check(arguments.length===2);
 return sha(JSON.stringify(['diagnostics-106',modules,family,state,diagnosticVectors(family,state)]));
}

// Retain the original survey's pinned PTY checks, lock, version, readiness,
// provisioning and saved/running hashes. Replace the paired loop only.
export function diagnosticProgram(ref,family,state){
 check(arguments.length===3&&ref?.disposableCopy===true&&ref.modules===modules&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.target,ref.config,ref.point].every(v=>
   typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)));
 const {kind,name,fields,cases}=definition(family,state);
 const parts=surveyProgram(ref).split('\nprobe_pair(){');
 check(parts.length===2&&parts[0].endsWith('\n}')&&parts[0].includes('discard(){'));
 const expected=state==='retained'?kind+' '+name+' { '+fields+' }':'';
 const script=[parts[0],"expected_object='"+expected+"'",
  'check_object(){',
  ' local observed',
  " observed=$(tmsh -q -c 'cd /Common; list "+kind+"' </dev/null 2>&1 | LC_ALL=C awk '",
  '  {if(NR>32 || length($0)>256 || $0~/[^a-zA-Z0-9_.\\/{} \\t-]/)exit 1',
  '   for(i=1;i<=NF;i++)line=line (line?" ":"") $i}',
  '  END{print line}',
  " ') || return 1",
  ' [[ "$observed" == "$expected_object" ]]',
  '}',
  'diagnose(){',
  ' local id=$1 permit result',
  ' shift',
  ' IFS= read -r -u 3 -t 45 permit && [[ "$permit" = "CHECK $id" ]] || exit 83',
  ' unchanged && check_object || exit 84',
  ' result=$(discard "$@") || exit 85',
  ' unchanged && check_object || exit 86',
  ' printf "%s|%s\\n" "$id" "$result"',
  '}',
  ...cases.map(({id,commands})=>'diagnose '+id+' '+commands.map(s=>"'"+s+"'").join(' ')),
  'unchanged && check_object && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|\bcommit(?:_\w+)?\b|\b(?:save|load) sys config|\bprobe_pair\b/.test(script));
 return script;
}

// Check ordered redacted findings only. A clean delete on an empty system,
// a changed spelling or a validation-only inverse cannot prove restoration.
export function diagnosticResults(family,state,lines,exitCode){
 check(arguments.length===4&&exitCode===0&&Array.isArray(lines));
 const rows=diagnosticVectors(family,state);
 check(lines.length===rows.length+1&&lines.at(-1)==='UNCHANGED');
 const checks=rows.map(({id},i)=>{
  check(typeof lines[i]==='string');
  const [key,result,...extra]=lines[i].split('|');
  check(key===id&&!extra.length&&/^(?:CLEAN|STAGE|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(result));
  return {id,result};
 });
 return {family,state,scope:diagnosticScope(family,state),checks,validationOnly:true,
  rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}
