// Fixed service declarations for checking one monitor property at a time.
import {healthExamples} from './rc91-health-examples.mjs';

export function probesExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const base=healthExamples().find(r=>r.id==='builtin-single').text;
 const out=[],probe='/Common/health91_probe',parent='/Common/health91_parent';
 for(const group of ['http','https','tcp']){
  const builtIn='/Common/'+group;
  const vip=base.replace('monitor /Common/http','monitor '+probe);
  const service=group==='https'?vip.replaceAll(':8080',':8443').replace('profiles {','profiles { /Common/serverssl { context serverside }'):vip;
  const port=group==='https'?8443:8080;
  const timing='interval 5 timeout 16';
  const request=group==='tcp'?'ping':'GET /ready HTTP/1.0\\r\\n\\r\\n';
  const exchange='send "'+request+'" recv "ready"';
  function add(key,label,settings,ancestor){
   const monitor=(name,from,fields)=>'ltm monitor '+group+' '+name+' { defaults-from '+from+(fields?' '+fields:'')+' }\n';
   const text=(ancestor?monitor(parent,builtIn,ancestor):'')+
     monitor(probe,ancestor?parent:builtIn,settings)+service;
   out.push(Object.freeze({id:group+'-'+key,group,label,text,repair:key==='standard'?null:group+'-standard'}));
  }
  add('standard','Check every 5 seconds with a 16 second timeout',timing);
  add('inherit','Keep the built-in settings','');
  add('fast','Check every second with a 4 second timeout','interval 1 timeout 4');
  add('equal','Make the interval equal to the timeout','interval 5 timeout 5');
  add('slow','Make the interval exceed the timeout','interval 10 timeout 5');
  add('zero','Set a zero interval','interval 0 timeout 16');
  add('negative','Set a negative interval','interval -1 timeout 16');
  add('timeout-zero','Set a zero timeout','interval 5 timeout 0');
  add('timeout-negative','Set a negative timeout','interval 5 timeout -1');
  add('up','Check healthy members every 10 seconds',timing+' up-interval 10');
  add('up-zero','Use the regular interval for healthy members',timing+' up-interval 0');
  add('up-fast','Check healthy members every second',timing+' up-interval 1');
  add('up-slow','Make the healthy interval exceed the timeout',timing+' up-interval 20');
  add('up-negative','Set a negative healthy interval',timing+' up-interval -1');
  add('delay','Delay recovery by 15 seconds',timing+' time-until-up 15');
  add('delay-long','Delay recovery beyond the timeout',timing+' time-until-up 60');
  add('delay-negative','Use a negative recovery delay',timing+' time-until-up -1');
  add('port','Check each member on its service port',timing+' destination *:'+port);
  add('wildcard','Follow the member address and port',timing+' destination *:*');
  add('bad-port','Use a port above 65535',timing+' destination *:65536');
  add('fixed','Check a fixed lab address and port',timing+' destination 192.0.2.61:'+port);
  add('transparent','Use transparent mode without a fixed destination',timing+' transparent enabled');
  add('transparent-fixed','Check a fixed address through each member',timing+' destination 192.0.2.61:'+port+' transparent enabled');
  add('exchange','Send a request and look for ready',timing+' '+exchange);
  add('send','Send a request without a response pattern',timing+' send "'+request+'"');
  add('receive','Set a response pattern only',timing+' recv "ready"');
  add('empty','Use an empty request and a response pattern',timing+' send "" recv "ready"');
  add('reverse','Reverse the check without a response pattern',timing+' reverse enabled');
  add('reverse-pattern','Reverse a request with a response pattern',timing+' '+exchange+' reverse enabled');
  add('reverse-delay','Delay recovery on a reversed check',timing+' '+exchange+' reverse enabled time-until-up 5');
  add('manual','Require manual recovery',timing+' manual-resume enabled');
  add('manual-delay','Combine manual recovery and a delay',timing+' manual-resume enabled time-until-up 5');
  add('child','Inherit timing from a custom parent','',timing);
  add('child-interval','Override only the interval above the inherited timeout','interval 20',timing);
  add('child-timeout','Override only the timeout below the inherited interval','timeout 3',timing);
  add('child-reverse','Inherit request and response for a reversed check','reverse enabled',timing+' '+exchange);
 }
 return Object.freeze(out);
}

// Comparisons for the second inventory. These never modify a submitted draft.
export function cadenceExamples(){
 if(arguments.length)throw Error('Fixed examples only');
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
   out.push(Object.freeze({group,key,text}));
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
 return Object.freeze(out);
}

export function cadencePair(proposal){
 const rows=cadenceExamples();
 const source=rows.find(row=>row.text===proposal);
 if(!source)return null;
 const mappings={
  'drain-alone':['drain-recv','Define a normal receive pattern as well as the drain pattern.'],
  'drain-send':['drain','Keep the request and add a normal receive pattern.'],
  'drain-reverse':['drain','Turn off reverse mode to preserve the drain response.'],
  'drain-inherit':['drain-reset','Clear the inherited drain response when enabling reverse mode.'],
  'drain-child':['drain-reset','Put the drain pattern on the parent and clear it on the reversed child. Check all other children first.'],
  'reverse-no-recv':['reverse-no-send','Compare an explicit receive pattern with an inherited request. Confirm the request is appropriate for this service.'],
  'child-equal':['child-override','Set both child values explicitly. Keep the timeout longer than the interval.'],
  'child-delay':['drain-reset','Remove the recovery delay from the reversed child. Review the parent response settings and the cleared drain pattern.']
 };
 const fix=mappings[source.key];
 if(!fix)return null;
 const target=rows.find(row=>row.group===source.group&&row.key===fix[0]);
 return target?[fix[1],target.text]:null;
}
