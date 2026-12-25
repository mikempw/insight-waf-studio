// A separate holdout varies the names, parent timing and service destination.
import {probesExamples} from '../public/rc91-probes-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function cadenceCases(){
 assert.equal(arguments.length,0);
 const out=[],fixtures=probesExamples();
 for(const group of ['http','https','tcp']){
  const service=fixtures.find(r=>r.id===group+'-standard').text.split('\n').slice(1).join('\n')
    .replaceAll('health91_','inspect91_').replace('198.51.100.95','198.51.100.96');
  const normal='interval 6 timeout 19';
  const send=group==='tcp'?'send "status"':'send "GET /status HTTP/1.0\\r\\n\\r\\n"';
  const recv='recv "available"',disable='recv-disable "drained"';
  const exchange=send+' '+recv;
  const reverse='reverse enabled';
  const prefix='ltm monitor '+group+' /Common/inspect91_';
  const parent='defaults-from /Common/'+group;
  function add(key,fields,ancestor){
   const text=(ancestor?prefix+'parent { '+parent+' '+ancestor+' }\n':'')+
      prefix+'probe { '+(ancestor?'defaults-from /Common/inspect91_parent':parent)+' '+fields+' }\n'+service;
   assert.ok(text.length<1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
    /^ltm (?:monitor https?|monitor tcp|pool|node|virtual) \/Common\/inspect91_[a-z]{1,12} \{ [A-Za-z0-9_./:{}"\\* -]+ \}$/.test(line)));
   out.push(Object.freeze({index:out.length,module:'cadence/'+group+'-'+key,text,sha256:sha(text)}));
  }
  add('standard',normal);
  add('irregular',normal+' up-interval 7');
  add('shorter',normal+' up-interval 4');
  add('longer',normal+' up-interval 23');
  add('explicit',normal+' transparent disabled reverse disabled');
  add('resume',normal+' manual-resume disabled time-until-up 9');
  add('drain',normal+' '+exchange+' '+disable);
  add('drain-alone',normal+' '+disable);
  add('drain-send',normal+' '+send+' '+disable);
  add('drain-recv',normal+' '+recv+' '+disable);
  add('drain-reverse',normal+' '+exchange+' '+disable+' '+reverse);
  add('drain-inherit',reverse,normal+' '+exchange+' '+disable);
  add('drain-child',disable,normal+' '+exchange+' '+reverse);
  add('drain-reset','recv-disable "" '+reverse,normal+' '+exchange+' '+disable);
  add('reverse-no-recv',normal+' '+send+' '+reverse);
  add('reverse-no-send',normal+' '+recv+' '+reverse);
  add('child-cadence','up-interval 7',normal);
  add('child-equal','timeout 6',normal);
  add('child-ok','interval 8',normal);
  add('child-delay','time-until-up 12',normal+' '+exchange+' '+reverse);
  add('child-override','interval 8 timeout 25',normal);
  add('explicit-defaults',normal+' up-interval 0 time-until-up 0 manual-resume disabled transparent disabled');
 }
 assert.equal(out.length,66);
 assert.equal(new Set(out.map(r=>r.sha256)).size,66);
 assert.equal(sha(JSON.stringify(out)),'dde62aa2108137af706c6c79c15eb9afe6c77eff64c53bc2cd54b0fd666f073c');
 return Object.freeze(out);
}
