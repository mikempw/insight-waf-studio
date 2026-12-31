import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {operations} from '../public/dns-operations.mjs';
import {dnsStages,dnsUndo} from './rc29-dns-lab.mjs';

const record=name=>JSON.parse(readFileSync(new URL('./'+name+'.json',import.meta.url),'utf8'));
const [profile,cache,resolver,pool,wide,site,listener]=operations;
const row=({module,task,object,value,address})=>({module,task,object,value,...(address?{address}:{})});
// Example listings test parser boundaries only. They are not appliance
// observations. The historical records below have their own scope.
const base=`sys provision ltm { level nominal }
sys provision Common/gtm { level nominal }
ltm profile dns Common/dns { }
ltm profile udp Common/udp { }
net vlan Common/studio_client { tag 71 }
`;
const examples=[
 'ltm profile dns Common/studio_dns { defaults-from Common/dns }',
 'ltm dns cache transparent Common/studio_cache { description Regional }',
 'ltm dns cache resolver Common/studio_resolver { description Regional route-domain Common/0 }',
 'gtm pool a Common/studio_dns_pool { fallback-ip 192.0.2.81 load-balancing-mode fallback-ip }',
 'gtm wideip a Common/shop.example.invalid { pools { Common/studio_dns_pool { order 0 } } }',
 'gtm datacenter Common/studio_east { description East }',
 'gtm listener Common/studio_dns_udp { address 192.0.2.53 ip-protocol udp port 53 profiles { Common/dns { } Common/udp { } } vlans { Common/studio_client } vlans-enabled }'
];
const poolBase=base+examples[3]+'\n';

test('historical DNS shape and inverse provenance distinguish discovery from transactions',()=>{
 const topics=record('rc30-topics');
 assert.equal(topics.result,'INSPECTED');
 assert.equal(topics.proposalVerified,false);
 for(const op of [cache,resolver])assert.deepEqual(topics.topics[op.kind].description,[]);
 const digest=s=>createHash('sha256').update(s+'\n').digest('hex');
 const accepted=(name,text)=>{
  const trace=record(name);
  assert.deepEqual([trace.version,trace.build,trace.mode,trace.unchanged],
    ['17.5.1.6','0.0.25','verify-merge',true]);
  assert.ok(trace.rows.some(r=>r.sha256===digest(text)&&r.status==='ACCEPTED'));
 };
 accepted('rc29-dns-ltm','ltm profile dns /Common/qa_dns { defaults-from /Common/dns }');
 accepted('rc30-dns-services','gtm datacenter /Common/qa_dc { description qa }\ngtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }');
 assert.equal(record('rc29-dns').rows[2].codes[0],'01070233');
 assert.equal(record('rc29-dns').rows[4].status,'SYNTAX_REJECTED');
 assert.equal(record('rc29-dns-transaction').mode,'transaction-validate-only');
 const prior=[],lab=base.replace('studio_client','qa_client');
 for(const [i,op] of [pool,wide,listener].entries()){
  const command=dnsStages[i];
  const input={...row(op),...op.parse(command),command};
  assert.equal(op.compile(input),command);
  assert.equal(op.inverse(input,lab,prior),dnsUndo[3-i]);
  prior.push(input);
 }
 assert.equal(listener.parse(dnsStages[3]),null);
});

for(const [i,op] of operations.entries())test(op.task+' canonical create, exact readback and creation-only rollback',()=>{
 const start=op===wide?poolBase:base;
 const input=row(op),command=op.compile(input);
 const {module,task,...values}=input;
 assert.deepEqual(op.parse(command),values);
 assert.equal(op.compile(op.parse(command)),command);
 assert.equal(op.inverse(input,start),'delete '+op.kind+' '+input.object);
 const listing=examples[i],post=start+listing;
 assert.equal(op.readback(input,post),true);
 assert.equal(op.readback(input,post.replaceAll('Common/','/Common/')),true);
 assert.throws(()=>op.inverse(input,post));
 const absent=start.replace('level nominal','level none').replaceAll('level nominal','level none');
 for(const bad of ['',absent,start+'gtm pool a Common/other {',start+'sys provision ltm { level nominal }',
   start+'\n'+listing+'\n'+listing,start+'"unfinished']){
  assert.throws(()=>op.inverse(input,bad));
  assert.equal(op.readback(input,bad),false);
 }
 for(const malformed of [
  listing.slice(0,-1),listing+'\n'+listing,listing.replace(' { ',' { other enabled '),
  listing.replace(' { ',' { '+listing.slice(listing.indexOf(' { ')+3,-1)),
  'gtm datacenter Common/dummy { description "'+listing+'" }',
  'gtm datacenter Common/dummy { '+listing+' }'
 ])assert.equal(op.readback(input,start+malformed),false);
 assert.throws(()=>op.inverse({...input,command:command+' extra'},start));
 assert.equal(op.readback({...input,command:'other'},post),false);
 assert.throws(()=>op.inverse(input,start,[input]));
 for(const bad of [command+' ',command+'\n',command+'; list sys',command.replace('create','modify'),
  command.replace('create ','create  '),command+' { }',command.replace(input.object,'/Common/none'),null]){
  assert.equal(op.parse(bad),null);
 }
 for(const key of Object.keys(values))for(const value of ['',';','*','all','/Common/all','"x"',123,values[key]+'\n',values[key]+' { }']){
  assert.throws(()=>op.compile({...input,[key]:value}));
 }
});

test('resolver requires a single default route domain in the matching listing scope',()=>{
 const input=row(resolver);
 const global='ltm dns cache resolver Common/studio_resolver {\n    description Regional\n    route-domain Common/0\n}\n';
 const scoped='ltm dns cache resolver studio_resolver {\n    description Regional\n    route-domain 0\n}\n';
 for(const [listing,route] of [[global,'Common/0'],[scoped,'0']]){
  const field='route-domain '+route;
  assert.equal(resolver.readback(input,base+listing),true);
  assert.equal(resolver.readback(input,base+listing.replaceAll('\n','\r\n')),true);
  assert.throws(()=>resolver.inverse(input,base+listing));
  for(const bad of ['',field+' '+field,'route-domain 1','route-domain Common/1',
   'route-domain /Other/0','route-domain 00','route-domain none',
   'route-domain '+(listing===global?'0':'Common/0')]){
   assert.equal(resolver.readback(input,base+listing.replace(field,bad)),false);
  }
  assert.equal(resolver.readback(input,listing),false);
  assert.equal(resolver.readback(input,base+listing.replace('Regional','Other')),false);
  assert.equal(resolver.readback(input,base+listing.replace('studio_resolver','other')),false);
 }
 assert.equal(resolver.readback(input,base+global+scoped),false);
 assert.equal(resolver.readback(input,base+scoped+global),false);
 assert.equal(resolver.readback(input,base+global.replaceAll('Common/','/Common/').replace('route-domain /Common/0','')),false);
 assert.equal(cache.readback(cache,base+examples[1].replace('Regional','Regional route-domain Common/0')),false);
 assert.equal(cache.readback(cache,base+examples[1].replace('Common/','')),false);
});

test('Wide IP requires one preceding or existing pool of the same type',()=>{
 const a=row(pool),w=row(wide);
 assert.throws(()=>wide.inverse(w,base),/prerequisite/);
 assert.throws(()=>wide.inverse(w,base+examples[3].replace('pool a','pool aaaa')));
 assert.throws(()=>wide.inverse(w,base,[a,a]));
 assert.throws(()=>wide.inverse(w,poolBase,[a]));
 assert.throws(()=>wide.inverse(w,base,[{...a,command:'other'}]));
 assert.equal(wide.inverse(w,base,[a]),wide.inverse(w,poolBase));
 assert.equal(wide.readback(w,poolBase+examples[4].replace('order 0','order 1')),false);
 assert.equal(wide.readback(w,base+examples[4]),false);
 for(const name of ['abc','a..b','upper.EXAMPLE','app.invalid.','a-.com','*.invalid','a_b.invalid']){
  assert.throws(()=>wide.compile({...w,object:'/Common/'+name}));
 }
});

test('disallow missing parents, cache aliasing, destination collisions and unintended network exposure',()=>{
 assert.throws(()=>profile.inverse(profile,base.replace('Common/dns','Common/other')));
 assert.throws(()=>profile.compile({...profile,value:'/Common/unknown'}));
 assert.throws(()=>cache.inverse(cache,base+examples[2].replace('studio_resolver','studio_cache')));
 assert.throws(()=>resolver.inverse(resolver,base,[{...row(cache),object:resolver.object}]));
 assert.throws(()=>resolver.inverse(resolver,base,[{...row(cache),object:'/Common/STUDIO_resolver'}]));
 assert.throws(()=>cache.inverse(cache,base+examples[2].replace('studio_resolver','STUDIO_cache')));
 for(const name of ['/Common/recursive','/Common/glob','/Common/Regex']){
  assert.throws(()=>listener.compile({...listener,object:name}));
  assert.throws(()=>listener.compile({...listener,value:name}));
  assert.throws(()=>wide.compile({...wide,value:name}));
 }
 for(const name of ['studio_client','dns','udp']){
  assert.throws(()=>listener.inverse(listener,base.replace('Common/'+name,'Common/other')));
 }
 for(const token of ['ltm virtual Common/other { destination Common/192.0.2.53:domain }',
  'ltm virtual Common/other { destination /Common/192.0.2.53%0:53 }',
  'gtm listener Common/other { address 192.0.2.53%0 port domain }',
  'ltm virtual Common/STUDIO_dns_udp { destination Common/192.0.2.1:443 }',
  'gtm listener Common/other { address 192.0.2.53 }']){
  assert.throws(()=>listener.inverse(listener,base+token));
 }
 for(const change of ['vlans-disabled','vlans-enabled enabled','vlans-enabled vlans-enabled']){
  assert.equal(listener.readback(listener,base+examples[6].replace('vlans-enabled',change)),false);
 }
 for(const bad of ['0.0.0.0','127.0.0.1','192.0.002.1','192.0.2.256','169.254.1.2','224.0.0.1','::1']){
  assert.throws(()=>pool.compile({...pool,value:bad}));
  assert.throws(()=>listener.compile({...listener,address:bad}));
 }
});
