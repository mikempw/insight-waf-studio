#!/bin/sh
# Run against a locally built Studio image. All fixtures live in container tmpfs.
set -eu
if [ "$#" -ne 1 ]; then echo 'Usage: sh scripts/rc59-container.sh IMAGE' >&2; exit 2; fi
image=$(docker image inspect --format '{{.Id}}' -- "$1")
# Resolve the tag once. Use a disposable, synthetic inventory so the server
# exercises configured-device safeguards without any host secrets or mounts.
cid=$(docker create --pull=never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /data:uid=1000,gid=1000,mode=0700 \
  --tmpfs /tmp:mode=1777 --env INVENTORY=/data/fixture.json \
  --env TOKEN_FILE=/data/session-token --env ALLOW_INACTIVE_CREATE=yes \
  --env ALLOW_INACTIVE_UPDATE=yes --env REQUIRE_SANDBOX_PASS=no \
  "$image" sh -ec '
    test "$(id -u)" != 0
    umask 077
    node --input-type=module <<EOF
import {randomBytes} from "node:crypto";
import {writeFileSync} from "node:fs";
writeFileSync(process.env.TOKEN_FILE,randomBytes(32).toString("hex"));
writeFileSync(process.env.INVENTORY,JSON.stringify([{id:"fixture",host:"offline.invalid",
  site:"isolated",ca:"/data/absent-ca",tokenFile:"/data/absent-device-token"}]));
EOF
    exec node server.mjs
  ')
cleanup() { docker rm -f "$cid" >/dev/null; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
docker start "$cid" >/dev/null
docker exec -i "$cid" node --input-type=module - <<'JS'
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
assert.notEqual(process.getuid(),0);
const base='http://127.0.0.1:8080';
for(let attempt=0;attempt<100;attempt++){
  try{
    const response=await fetch(base+'/readyz',{signal:AbortSignal.timeout(1000)});
    if(response.ok)break;
  }catch{}
  await delay(100);
}
async function get(path){
  const response=await fetch(base+path,{signal:AbortSignal.timeout(3000),redirect:'error'});
  assert.equal(response.status,200,path);
  return response.json();
}
assert.deepEqual(await get('/readyz'),{serving:true});
assert.deepEqual(await get('/healthz'),{ok:true});
const bearer='Bearer '+readFileSync(process.env.TOKEN_FILE,'utf8');
async function post(op,status,body={},auth=true){
  const response=await fetch(base+'/api/'+op,{method:'POST',redirect:'error',
    signal:AbortSignal.timeout(3000),body:JSON.stringify(body),
    headers:{'content-type':'application/json',...(auth?{authorization:bearer}:{})}});
  assert.equal(response.status,status,op);
  return response.json();
}
await post('state',401,{},false);
const state=await post('state',200);
assert.equal(state.identity.role,'admin');
assert.equal(state.demo,false);
assert.equal(state.requireTest,true);
assert.equal(state.devices.length,1);
assert.equal(state.devices[0].id,'fixture');
assert.match(state.writeHold,/^Device writes disabled\./);
for(const key of ['enabled','workEnabled','allowCreate','allowUpdate'])
  assert.equal(state[key],false,key);
for(const key of ['previewCreate','previewUpdate'])assert.equal(state[key],true,key);
const writes=['stage','work-stage','bigip/create-inactive','bigip/update-inactive'];
for(const op of writes){
  const denied=await post(op,400,{id:'fixture',approved:true,rollbackVerified:true});
  assert.equal(denied.error,state.writeHold,op);
}
const audit=await post('audit/report',200);
for(const op of writes){
  const events=audit.items.filter(event=>event.op===op);
  assert.deepEqual(events.map(event=>[event.role,event.status]),[['admin','denied']],op);
}
assert.deepEqual(await get('/healthz'),{ok:true});
console.log('Isolated Studio smoke passed. Non-root, ready, healthy, four admin write denials audited.');
JS
