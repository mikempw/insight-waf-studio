// Package browser assets only. The allowlist excludes controller code, tests,
// operator files, journals, environment variables and local build products.
import {readFileSync,writeFileSync} from 'node:fs';
import {gzipSync} from 'node:zlib';
import {createHash} from 'node:crypto';
import {deepStrictEqual,ok} from 'node:assert/strict';

const files=[
'index.html',
'readiness.mjs',
'readiness.css',
'qualification.mjs',
'rc88-mcpd-index.mjs',
'rc88-forecast.mjs',
'rc88-full-lookup.mjs',
'rc88-preflight.mjs',
'rc88-native.mjs',
'rc88-native-worker.js',
'rc88-name-comparison.mjs',
'rc88-review-catalog.mjs',
'rc88-review-catalog-data.mjs',
'rc88-accepted-review.mjs',
'rc91-structural-inverse.mjs',
'rc91-remedies.mjs',
'rc91-remedy-data.mjs',
'rc91-state-data.mjs',
'rc91-component.mjs',
'rc91-extended-data.mjs',
'rc91-triple-builder.mjs',
'rc88-rejection-review.mjs',
'rc88-rejection-data.mjs',
'rc88-recovery-review.mjs',
'rc88-full-data.mjs',
'rc91-matrix-data.mjs',
'rc91-transient-data.mjs',
'rc91-protocol-data.mjs',
'rc91-restore-vectors.mjs',
'rc91-edit-vectors.mjs',
'rc91-edit-builder.mjs',
'rc91-edit-baseline.mjs',
'rc91-restore-data.mjs',
'rc91-access-builder.mjs',
'rc91-accessfix-examples.mjs',
'rc91-health-builder.mjs',
'rc91-health-examples.mjs',
'rc91-hostnames-examples.mjs',
'rc91-tlsparent-examples.mjs',
'rc91-tlssequence-examples.mjs',
'rc91-h2-builder.mjs',
'rc91-h2-examples.mjs',
'rc91-h2router-examples.mjs',
'rc91-h2extra-examples.mjs',
'rc91-transport-review.mjs',
'rc91-profile-fix.mjs',
'rc91-profile-orders.mjs',
'rc91-profile-order-data.mjs',
'rc91-faststack-builder.mjs',
'rc91-faststack-flow.mjs',
'rc91-faststack-data.mjs',
'rc91-faststack-evidence.mjs',
'rc91-faststack-vectors.mjs',
'rc91-fastpath-examples.mjs',
'rc91-fpcontrol-examples.mjs',
'rc91-h2mode-examples.mjs',
'rc91-sni-builder.mjs',
'rc91-sni-examples.mjs',
'rc91-tlsstack-examples.mjs',
'rc91-ceilings-examples.mjs',
'rc91-limits-examples.mjs',
'rc91-probes-examples.mjs',
'rc91-backlog-vectors.mjs',
'rc91-backlog-data.mjs',
'rc91-threshold-vectors.mjs',
'rc91-threshold-data.mjs',
'rc91-quorum-data.mjs',
'rc91-quorum-vectors.mjs',
'rc91-edge-builder.mjs',
'rc91-bindings-examples.mjs',
'rc91-private-examples.mjs',
'rc91-edge-examples.mjs',
'rc91-dual-builder.mjs',
'rc91-dual-data.mjs',
'rc91-dual-vectors.mjs',
'rc91-affinity-builder.mjs',
'rc91-affinity-data.mjs',
'rc91-affinity-vectors.mjs',
'rc91-http-builder.mjs',
'rc91-http-data.mjs',
'rc91-http-vectors.mjs',
'rc91-access-examples.mjs',
'rc91-iroutes-examples.mjs',
'rc91-iroutes-alternatives.mjs',
'rc91-iroutes-builder.mjs',
'rc91-dnswaf-examples.mjs',
'rc91-dnswafcustom-examples.mjs',
'rc91-dnswaf-alternatives.mjs',
'rc91-dnswaf-builder.mjs',
'rc91-sites-examples.mjs',
'rc91-queries-examples.mjs',
'rc91-sites-builder.mjs',
'rc91-edit-data.mjs',
'rc91-order-data.mjs',
'rc88-paired.mjs',
'rc88-paired-data.mjs',
'rc88-review-editor.mjs',
'rc88-settings-draft.mjs',
'rc88-service-fixes.mjs',
'rc88-module-draft.mjs',
'merge-generator.mjs',
'rc88-ltm-examples.mjs',
'rc88-review.mjs',
'qualification-data.mjs',
'verification.mjs',
'rollback-evidence.mjs',
'change-wizard.mjs',
'recorded-batches.mjs',
'rc91-tmsh.mjs',
'rc91-tmsh-data.mjs',
'rc91-merge-forecast.mjs',
'rc91-pair-builder.mjs',
'rc91-pair-templates.mjs',
'rc91-service-comparison.mjs',
'rc91-flow.mjs',
'rc91-firewall-builder.mjs',
'rc91-firewall-alternatives.mjs',
'rc91-firewall-examples.mjs',
'rc91-acl-vectors.mjs',
'rc91-acl.mjs',
'rc91-acl-data.mjs',
'rc91-acl-builder.mjs',
'rc91-persistence-builder.mjs',
'rc91-snat-builder.mjs',
'rc91-snat-alternatives.mjs',
'rc91-snat-examples.mjs',
'rc91-translations-examples.mjs',
'rc91-persistence-alternatives.mjs',
'rc91-persistence-examples.mjs',
'rc91-derived-examples.mjs',
'rc91-acl-comparison.mjs',
'rc91-acl-merge.mjs',
'rc91-filter-examples.mjs',
'rc91-waf-builder.mjs',
'rc91-waf-alternatives.mjs',
'rc91-guard-examples.mjs',
'rc91-waf-examples.mjs',
'rc91-routing-builder.mjs',
'rc91-routing-examples.mjs',
'rc91-priority-builder.mjs',
'rc91-weight-examples.mjs',
'rc91-priority-examples.mjs',
'rc91-selection-builder.mjs',
'rc91-selection-examples.mjs',
'rc91-service-builder.mjs',
'rc91-service-templates.mjs',
'declaration-review.mjs',
'verified-alternatives.mjs',
'merge-examples.mjs',
'task-evidence.mjs',
'offline-worker.js',
'revisions.mjs',
'coverage.mjs',
'protection.mjs',
'cve.mjs',
'setup.mjs',
'studio.css',
'app.mjs',
'devices.mjs',
'policy.mjs',
'import.mjs',
'workspace.mjs',
'catalog.mjs',
'document.mjs',
'checkpoint.mjs',
'creation-draft.mjs',
'traffic.mjs',
'playback.mjs',
'wizard.mjs',
'entities.mjs',
'comparison.mjs',
'live.mjs',
'provision.mjs',
'reports.mjs'
];
const sha=b=>createHash('sha256').update(b).digest('hex');
export function offlineBundle(){
 const decode=data=>new TextDecoder('utf-8',{fatal:true}).decode(data).replaceAll('\r\n','\n');
 const source=f=>decode(readFileSync(new URL(f,import.meta.url)));
 const server=source('../server.mjs');
 const list=server.match(/const assets=new Map\(\[(.*?)\]\.map\(f=>/s);
 ok(list,'Check the Studio asset list before rebuilding');
 deepStrictEqual(list[1].split(',').map(x=>x.trim()),files.map(f=>"'"+f+"'"));
 const rows=files.map(f=>{
  ok(/^[a-z0-9-]+\.(?:m?js|css|html)$/.test(f));
  let data=source('../public/'+f);
  if(f==='index.html'){
   data=data.replace('<html lang="en">','<html lang="en" data-edition="offline">')
    .replace('Insight · BIG-IP Studio','Insight · BIG-IP Studio Offline')
    .replace('Deployment blocked','Offline validation')
    .replace('Local editor','Offline')
    .replace('Replay saved traffic against two policies or test a draft on a sandbox VE.','Compare two policies using saved traffic in this browser.');
   ok(data.includes('data-edition="offline"'));
  }
  if(f==='studio.css')data+='\n#access,#save,#chooseDevice,#liveReplay,#remoteReplay,.rustDemo,.replayTools,.supportTools .startTools,[data-tab="sources"],[data-tab="history"],[data-tab="fleet"],[data-go="sources"],[data-v="vLab"],#vLab,div:has(> #vNative){display:none!important}@media(min-width:800px){#welcome .policyTools{grid-template-columns:repeat(2,minmax(0,1fr))}}\n';
  return [f==='index.html'?'/':'/'+f,data];
 });
 const payload=Buffer.from(JSON.stringify(rows));
 const compressed=gzipSync(payload,{level:9});
 compressed[9]=255; // Gzip OS field. Same bytes for Windows and Linux builds.
 return source('./rc88-offline-runtime.mjs').replace("'__EXPECTED__'",JSON.stringify(sha(payload)))
   .replace("'__ASSETS__'",JSON.stringify(compressed.toString('base64')));
}
if(import.meta.main){
 ok(process.argv.length===3,'Provide a new destination .mjs file');
 const bundle=offlineBundle();
 writeFileSync(process.argv[2],bundle,{flag:'wx',mode:0o600});
 console.log('SHA-256',sha(bundle));
}
