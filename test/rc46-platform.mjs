import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {fixtures} from './rc46-lab.mjs';

// Exact platform fixtures with known original settings. No arbitrary values
// from the MCP request enter the generated batch.
export const singletons=new Map([
 ['sys ntp { servers { time.example.invalid } }',[
  'sys ntp servers','servers none',
  'modify sys ntp servers replace-all-with { time.example.invalid }',
  'modify sys ntp servers none']],
 ['analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }',[
  'analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port',
  'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
  'modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514',
  'modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0']],
 ['sys url-db download-schedule urldb { status false }',[
  'sys url-db download-schedule urldb status','status true',
  'modify sys url-db download-schedule urldb status false',
  'modify sys url-db download-schedule urldb status true']],
 ['sys provision sslo { level nominal }',[
  'sys provision sslo level','level none',
  'modify sys provision sslo level nominal',
  'modify sys provision sslo level none']]
]);
export async function platform(args,modules,indexes){
 const rows=await fixtures();
 assert.match(modules,/^[a-z]+(,[a-z]+)*$/);
 assert.ok(indexes.length&&new Set(indexes).size===indexes.length);
 let script=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
   readFileSync(new URL('../offline/src/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 script+='\nunset LC_ALL\n[ "$mode" = PTY ] || exit 70\n'+
   'levels=$(tmsh -q list sys provision level | awk \'$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}\' | sort | paste -sd,) || exit 71\n'+
   '[ "$levels" = "'+modules+'" ] || exit 72\n';
 for(const i of indexes){
  assert.ok(Number.isSafeInteger(i));
  const {text,modules:levels}=rows[i];
  assert.equal(modules,levels);
  const [query,before,change,undo]=singletons.get(text.trim());
  script+=`
value=$(tmsh -q -c 'list ${query}' | sed '1d;$d' | xargs) || exit 73
[ "$value" = '${before}' ] || exit 74
[ "$(snapshot)" = "$first" ] || exit 75
interactive_check '${change}' || exit 76
interactive_check '${change}' '${undo}' || exit 77
[ "$(snapshot)" = "$first" ] || exit 78
echo "DISCARDED ${i}"
`;
 }
 const cmd="/bin/bash -c '"+script.replaceAll("'","'\\''")+"'";
 const r=spawnSync('/usr/bin/ssh',[...args,cmd],{encoding:'utf8',timeout:150000,maxBuffer:4096,stdio:['ignore','pipe','inherit']});
 const [stamp,...lines]=r.stdout.trim().split('\n');
 console.error('exit',r.status,lines.filter(s=>/^[A-Z0-9_ ]+$/.test(s)));
 assert.equal(r.status,0);
 assert.match(stamp,/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
 assert.deepEqual(lines,indexes.flatMap(i=>['CLEAN','CLEAN','DISCARDED '+i]));
 return {result:'OBSERVED',rows:indexes.map(i=>[rows[i].id,1])};
}
