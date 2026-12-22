import test from 'node:test';
import assert from 'node:assert/strict';
import {checkMirror} from './rc29-ha-mirror.mjs';

// RC.29 attended evidence format, replayed in memory. Mutations below are
// test inputs for the parser and make no new observations about either VE.
const active=Object.freeze({
 failover:'Failover active for 0d 00:00:59',
 sync:'Status   In Sync',
 mirror:'traffic-group-1  [0.0]  connected closed 0 0 2 0 0 0 0\ntraffic-group-1  [0.1]  connected closed 1 0 2 0 0 2 0',
 connections:'Sys::Connections\n198.18.77.4:54706 198.18.77.3:8080 198.18.78.3:54706 198.18.78.5:8443 tcp 0 (tmm: 1) none none\nTotal records returned: 1'
});
const standby=Object.freeze({...active,failover:'Failover standby',mirror:active.mirror.replaceAll('0 2 0 0','0 0 0 0')});
const result={sample:'MATCHING_MIRROR',deploymentEnabled:false};
const mutate=(peer,key,from,to)=>({...peer,[key]:peer[key].replace(from,to)});

test('mirror replay tolerates different cumulative counters, sample ages and worker order',()=>{
 const right={...standby,mirror:standby.mirror.split('\n').reverse().join('\r\n'),
   connections:standby.connections.replace('tcp 0','tcp 1').replaceAll('\n','\r\n')};
 assert.deepEqual(checkMirror(active,right),result);
 assert.deepEqual(checkMirror(right,active),result);
});

test('a stale or contradictory election or sync sample cannot mask a split pair',()=>{
 assert.throws(()=>checkMirror(active,active));
 assert.throws(()=>checkMirror(standby,standby));
 for(const failover of ['Failover active\nFailover standby','Failover active (offline)',
   'Failover active for 0d 00:00:60','Failover active\nFailover active','Failover active standby']){
   assert.throws(()=>checkMirror({...active,failover},standby),failover);
 }
 for(const sync of ['Status In Sync\nStatus Changes Pending','Status Disconnected\nStatus In Sync',
   'Status In Sync\nStatus In Sync','Status In Sync\nDetails Changes Pending','Status\nIn Sync']){
   assert.throws(()=>checkMirror(active,{...standby,sync}),sync);
 }
});

test('workers must be complete and agree on current copies for the observed connection',()=>{
 const [zero,one]=active.mirror.split('\n');
 for(const mirror of [one,zero+'\n'+one+'\n'+one,active.mirror.replace('[0.0]','[0.01]'),
   active.mirror.replace('[0.0]','[0.2]'),active.mirror.replace('closed','unknown'),
   active.mirror.replace('0 0 2','999999999999999999999 0 2'),
   active.mirror.replace('0 0 0 0\n','0 0 0 1\n'),active.mirror+'\ntraffic-group-1 bad',
   zero.replace(/0 0$/,'2 0')+'\n'+one.replace(/2 0$/,'0 0')]){
   assert.throws(()=>checkMirror({...active,mirror},{...standby,mirror}),mirror);
 }
 for(const mirror of [zero.replace(/0 0$/,'1 0')+'\n'+one,active.mirror.replace(/2 0$/,'1 0')]){
   assert.throws(()=>checkMirror({...active,mirror},standby));
 }
 const both=active.mirror.replace(/0 0\n/,'2 0\n');
 assert.throws(()=>checkMirror({...active,mirror:both},mutate({...standby,mirror:both},'connections','tmm: 1','tmm: 0')));
});

test('a matching address tuple cannot excuse a malformed connection or invalid port',()=>{
 for(const [from,to] of [['77.4:54706','77.4:0'],['78.3:54706','78.3:65536'],[':54706',':0001'],
   ['tcp 0','udp 0'],['tcp 0','tcp -1'],['tmm: 1','tmm: 2'],['tmm: 1','tmm: 0'],
   [' (tmm: 1) none none',''],['none none','none none extra'],['returned: 1','returned: 2']]){
   const change=peer=>mutate(peer,'connections',from,to);
   assert.throws(()=>checkMirror(change(active),change(standby)),from+' -> '+to);
 }
 for(const from of ['77.4:54706','78.3:54706']){
   assert.throws(()=>checkMirror(active,mutate(standby,'connections',from,from.replace('54706','54707'))));
 }
});
