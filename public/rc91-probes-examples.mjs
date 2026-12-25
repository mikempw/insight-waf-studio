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
