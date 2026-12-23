// Cooperative contention test only. The directories live under /var/run.
// Neither directory nor an old owner's token can be replaced on acquisition.
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';

export function lockScript(mac,owner,verb){
 assert.match(mac,/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/);
 assert.match(owner,/^[0-9a-f]{64}$/);
 const commands={
  acquire:`if mkdir "$base" 2>/dev/null; then
 mkdir "$mine"
 echo ACQUIRED
else
 test -d "$base" && test ! -L "$base" || exit 71
 echo BUSY
fi`,
  check:'test -d "$mine" && test ! -L "$mine" && echo OWNED',
  release:`test -d "$mine" && test ! -L "$mine" || exit 72
rmdir "$mine"
rmdir "$base"
echo RELEASED`,
  absent:'test ! -e "$base" && test ! -L "$base" && echo ABSENT'
 };
 assert.ok(Object.hasOwn(commands,verb));
 return `set -eu
umask 077
test "$(cat /sys/class/net/eth0/address)" = '${mac}'
base=/var/run/insight-studio-rc59
mine="$base/${owner}"
${commands[verb]}
`;
}

export function pairTrial(command,inspect){
 const owner=randomBytes(32).toString('hex'),held=[];
 const compare=()=>{
  for(const i of held){
   assert.equal(command(i,owner,'check'),'OWNED');
   assert.equal(command(i,randomBytes(32).toString('hex'),'acquire'),'BUSY');
   assert.equal(command(i,owner,'check'),'OWNED');
  }
 };
 let review;
 try{
  for(const i of [0,1]){
   assert.equal(command(i,owner,'acquire'),'ACQUIRED');
   held.push(i);
  }
  compare();
  review=inspect();
  assert.equal(review.result,'OBSERVED');
  compare();
 }finally{
  const failures=[];
  for(const i of held.reverse()){
   try{
    assert.equal(command(i,owner,'release'),'RELEASED');
    assert.equal(command(i,owner,'absent'),'ABSENT');
   }catch(e){failures.push(e)}
  }
  if(failures.length)throw new AggregateError(failures,'Check lab controller reservations');
 }
 return {...review,cooperative:{devices:2,contendersBlocked:4,cleanupVerified:true}};
}
