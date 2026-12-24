// Offline audit of frozen VE merge observations. Do not infer licensing,
// exercised traffic or profile support from the declaration's object names.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {buildIndex} from './rc88-mcpd-index.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {checkRecorded} from './rc88-predict.mjs';
import index from '../public/rc88-mcpd-index.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const parts=[0,1,2,3,4,5,6,'variants','followup'];
const pins=[
 'b53da3502fedb4dcd6527a731c2bccecf69f536ee93c052d82f28c9c4025f0cd',
 '2a3b8b2d37ed55d7ac2ca613272f435b45f960494e468380f207f53d40b2fb64',
 'bf583a6ff7bc0e22fbbc4a77be8e18a3c54310ee3fb4f95542277e57d5c8cbbd',
 '263a94061f7a29ca06fe39d181a192f71c01dda1f3dbb18f04e0e5ca26efd222',
 '703ea6fb95e0afd102f1885ebdcde428082724ed6b16c165991a7538aef2d6fb',
 '62b26bea8ce318353bef79e75eb1ef125e0448462fd1a66caf6cf54ffc64c04c',
 '533bb2e1af79a7f635dbecd07e0d4be017daf99f98cd2d8dc488cc6bb7e116d0',
 'b974a1589c7850640dee06f1a5d22a120077308e52f2901e925d4a6d99c5306c',
 '262940667c4cfe89e330f8490111917c1102528b62da7bf449274627922ffb3d'
];
const read=name=>readFileSync(new URL('../test/rc88-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const clean=()=>({total:0,accepted:0,mcpd:0,syntax:0,input:0,warning:0,unknown:0});
const bucket=status=>{
 switch(status){
  case 'ACCEPTED':return 'accepted';
  case 'MCPD_REJECTED':return 'mcpd';
  case 'INPUT_REJECTED':return 'input';
  case 'SYNTAX_REJECTED':return 'syntax';
  case 'MONITOR_WARNING':case 'APM_LOG_WARNING':return 'warning';
  case 'INCONCLUSIVE':return 'unknown';
  default:throw Error('Unknown observed outcome');
 }
};
const count=(group,status)=>{group.total++;group[bucket(status)]++};
function add(groups,key,status){
 if(!groups.has(key))groups.set(key,clean());
 count(groups.get(key),status);
}

// Only valid for the pinned fixtures below. The source is left-aligned,
// nested fields and Tcl bodies are indented. Unknown roots fail the audit.
const families=[
 ['ltm profile client-ssl','SSL'],['ltm profile server-ssl','SSL'],
 ['ltm profile analytics','AVR'],['ltm rule','iRules'],['ltm lsn-pool','CGNAT'],
 ['ltm','LTM'],['gtm','DNS'],['apm url-filter','SWG'],['apm','APM'],['asm','ASM'],
 ['security firewall','AFM'],['security anti-fraud','FPS'],['security dos','DoS'],
 ['security log','Security log'],['sys provision sslo','SSLO provisioning'],
 ['sys url-db','URL database'],['sys application service','Application service'],
 ['sys ntp','System NTP'],['auth partition','Admin partition'],['cm device-group','HA group'],
 ['analytics global-settings','Analytics'],['ilx workspace','iRules LX'],['pem','PEM'],['net','Network']
];
export function objectFamilies(text){
 const group=new Set();
 for(const line of text.split('\n')){
  if(!line||/^(\s|})/.test(line))continue;
  const match=families.find(([prefix])=>line.startsWith(prefix+' '));
  assert.ok(match,'Unclassified declaration family');
  group.add(match[1]);
 }
 assert.ok(group.size,'No declaration family');
 return [...group].sort().join(' + ');
}

function earlier(){
 const groups=new Map(),all=clean(),seen=new Set(),hashes=new Set();
 for(const [version,build,profile,hash,,,status] of index.rows){
  assert.equal(version,'17.5.1.6');assert.equal(build,'0.0.25');
  const key=profile+'/'+hash;
  assert.ok(!seen.has(key));seen.add(key);hashes.add(hash);
  add(groups,profile,status);count(all,status);
 }
 return {groups,all,unique:hashes.size};
}

export function checkedReceipt(part,raw,inputs,forecast){
 const i=parts.indexOf(part);
 assert.ok(i>=0);
 assert.equal(sha(raw),pins[i],'Unexpected paired VE receipt');
 const record=JSON.parse(raw);
 assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
 assert.equal(forecast.part,part);
 assert.equal(sha(JSON.stringify(inputs.map(r=>r.sha256))),forecast.inputs);
 const predictions=forecast.rows.map(rows=>rows.map(r=>r[0]));
 checkRecorded(record,'873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7',
  {part,inputs:forecast.inputs,predictions,worker:index.engine});
 return record;
}

export async function audit(){
 await prepareFull();
 assert.deepEqual(await buildIndex(),index);
 const plan=read('native-forecast');
 assert.equal(sha(plan),'8fb0a9180ad6e7f3e5fcfb3de1217490e26abe7825a40e44222abf4561b07a1e');
 const {results}=JSON.parse(plan);
 assert.deepEqual(results.map(f=>f.part),parts);
 const hashes=new Set(),groups=new Map(),byPart=new Map(),all=clean();
 const history=Map.groupBy(index.rows,r=>r[3]);
 const unpaired=new Map(),unpairedTotal=clean();
 let conflicts=0,templates=0,strictReviews=0,unknownForecasts=0,mismatches=0;
 for(const forecast of results){
  const {part}=forecast;
  const cases=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(cases,selectCases('rc88-full-apm-'+part));
  const {reports}=checkedReceipt(part,read('native-live-'+part),cases,forecast);
  for(const [j,{text,sha256}] of cases.entries()){
   assert.equal(sha(text),sha256);
   assert.ok(!hashes.has(sha256),'Repeated declaration');hashes.add(sha256);
   if(text.includes('@EPHEMERAL@'))templates++;
   const family=objectFamilies(text);
   const status=reports[0][j][1];
   if(status!==reports[1][j][1])conflicts++;
   for(const i of [0,1]){
    const actual=bucket(reports[i][j][1]);
    const [strict,predicted]=forecast.rows[i][j];
    if(strict==='REVIEW')strictReviews++;
    if(predicted==='UNKNOWN'||actual==='unknown')unknownForecasts++;
    else if(!(actual==='accepted'?['MODELED_PASS','ACCEPTANCE_POSSIBLE']:actual==='warning'?
     ['WARNING_RISK']:['REJECTION_RISK']).includes(predicted))mismatches++;
   }
   if(profileContext(family)==='Neither'){
    const needs=requiredFlags(family);
    const prior=(history.get(sha256)??[]).filter(r=>includesAll(r[2],needs));
    const outcomes=new Set(prior.map(r=>r[6]));
    const single=outcomes.size===1?[...outcomes][0]:'INCONCLUSIVE';
    add(unpaired,family,single);count(unpairedTotal,single);
   }
   add(groups,family,status);add(byPart,part,status);count(all,status);
  }
 }
 // Only collapse the paired table if every per-input observation agrees.
 assert.equal(conflicts,0,'Separate profile tables required');
 return {earlier:earlier(),paired:{groups,byPart,all,unpaired,unpairedTotal,templates,conflicts,strictReviews,unknownForecasts,mismatches}};
}

// An explicit provision flag supplies context only. Do not infer licensed
// features from the presence or absence of a flag, especially for singletons.
const flags=new Map(Object.entries({AFM:'afm',APM:'apm',ASM:'asm',DNS:'gtm',LTM:'ltm',
 'iRules LX':'ilx',AVR:'avr',CGNAT:'cgnat',PEM:'pem',FPS:'fps',DoS:'dos',
 SWG:'swg','URL database':'urldb','SSLO provisioning':'sslo'}));
const requiredFlags=family=>family.split(' + ').map(tag=>flags.get(tag)).filter(Boolean);
const includesAll=(profile,needs)=>needs.every(n=>profile.split(',').includes(n));
export function profileContext(family){
 const needs=requiredFlags(family);
 if(!needs.length)return 'n/a';
 const names=profiles.filter(p=>includesAll(p,needs));
 return ['Neither',names[0]==='asm,ltm'?'ASM':'APM','Both'][names.length];
}

function table(title,groups,total,context=false){
 const lines=[
  '| '+title+' | Inputs | Accepted | MCPD reject | Syntax reject | Input reject | Warning | Unknown |'+(context?' Profile flags |':''),
  '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |'+(context?' --- |':'')
 ];
 const entries=[...groups];
 if(typeof entries[0][0]==='string')entries.sort(([a],[b])=>a<b?-1:a>b?1:0);
 for(const [k,v] of [...entries,['**Total**',total]]){
  const data=[v.accepted,v.mcpd,v.syntax,v.input,v.warning,v.unknown];
  assert.equal(data.reduce((a,b)=>a+b),v.total);
  lines.push('| '+[k,v.total,...data,...(context?[v===total?'':profileContext(k)]:[])].join(' | ')+' |');
 }
 return lines.join('\n');
}

export function render({paired:p,earlier:h}){
 const groups=[...p.groups],total=p.all.total*2;
 const haveBoth=groups.filter(([,r])=>r.accepted&&r.mcpd).length;
 const missing=groups.filter(([family])=>profileContext(family)==='Neither');
 return [
  '# RC.91 historical VE merge coverage',
  'This offline report covers the frozen TMOS 17.5.1.6 build 0.0.25 merge trials. It does not contact a device. It excludes hardware, TMSH transaction trials, committed changes and rollback. The tables describe overlapping groups. Do not add their totals.',
  '## Paired appliance results',
  'Each of the two VEs received the same '+p.all.total+' distinct declarations, including '+p.templates+' credential templates. ASM + LTM and APM + LTM agreed on the outcome class of every declaration. Counts below are per VE. The comparison preserves separate syntax, input and MCPD rejections. A warning is a separate outcome.',
  'The frozen forecast matched '+(total-p.mismatches-p.unknownForecasts)+' of '+total+' outcomes with '+p.mismatches+' classifier disagreements and '+p.unknownForecasts+' unknowns. The forecast distinguishes possible acceptance, rejection risk and warning risk. It groups syntax, input and MCPD rejections under rejection risk. The strict verifier still required review for '+p.strictReviews+' profile outcomes. This is a comparison with recorded results, without a new engine run or a claim of accuracy on unseen configurations.',
  '### Explicit object families',
  'Only '+haveBoth+' of '+groups.length+' object-family sets include both an acceptance and an MCPD rejection. The remaining sets need more controls. Each declaration contributes to one set, based on its explicit top-level objects. A nested reference to a profile or rule never adds a second object family. DNS groups GTM objects including links. SSL groups client and server SSL profiles. SSLO provisioning represents a provisioning setting only.',
  'Profile flags show which paired inventories listed the relevant module names. ASM and APM refer to their respective LTM profiles. Neither means at least one relevant provisioning flag is absent in each inventory. This affects '+missing.length+' sets covering '+missing.reduce((n,[,r])=>n+r.total,0)+' declarations. The label n/a indicates no separate flag was assessed. The flags describe inventory only. Neither module operation nor licensing follows from parser acceptance.',
  table('Object families',p.groups,p.all,true),
  '### Earlier evidence for flags missing from the pair',
  'For the '+p.unpairedTotal.total+' inputs marked Neither, this table checks the earlier archive for an exact declaration hash on a profile listing every tracked flag for the family. Each declaration counts once. Unknown covers absent, inconclusive or conflicting observations. A renamed declaration cannot inherit its source result. A GTM link recorded with LC alone does not establish the GTM flag.',
  table('Object families',p.unpaired,p.unpairedTotal),
  '### Source partitions',
  'These are the same declarations grouped by [trial partition](test/rc88-full-trial.mjs). Parts 0 through 6 cover the primary corpus. The remaining two parts use renamed inputs. Duplicate declaration hashes fail the audit. Repeated observations of the same inputs are excluded.',
  table('Partition',p.byPart,p.all),
  '## Earlier provisioning profiles',
  'The [historical index](public/rc88-mcpd-index.mjs) contains '+h.unique+' distinct proposal hashes across '+h.groups.size+' provisioning profiles. Each profile and proposal pair is counted once. The profiles refer to provisioned modules, irrespective of the objects in a declaration. For example, a profile with AFM enabled may have validated a declaration containing only LTM objects. Unknown includes the inconclusive iRules LX record. Neither paired iRules LX syntax rejection supplies a successful control on that original profile.',
  table('Provisioned profile',h.groups,h.all),
  '## Reproduce',
  'From the repository root on Node 24, run `node scripts/rc91-module-coverage.mjs` to print this report and `node --test test/rc91-module-coverage.test.mjs` to check it. The audit rebuilds the historical index, verifies the [frozen forecasts](test/rc88-native-forecast.json) and all nine native-live receipts against pinned digests, binds each to its exact inputs and checks both profile orders. A mismatch in paired outcome classes requires separate profile tables.',
  'For the next paired run, partition 5 covers the broadest range of families with both positive and negative inputs. Retest the missing control types on profiles that actually provision each relevant module. Keep untested profiles and absent combinations unknown.'
 ].join('\n\n')+'\n';
}
if(import.meta.main)process.stdout.write(render(await audit()));
