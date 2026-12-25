// Isolate pool queuing and recovery policies on the same three-member service.
import {healthExamples} from './rc91-health-examples.mjs';

export function limitsExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const service=healthExamples().find(r=>r.id==='builtin-single').text;
 const out=[];
 const add=(group,key,label,pool,virtual='',limited=true,repair='standard')=>{
  const base=limited?service.replaceAll(' priority-group ',' connection-limit 20 priority-group '):service;
  const text=base.replace(' monitor /Common/http }',' monitor /Common/http '+pool+' }')
    .replace(' ip-protocol tcp pool ',' ip-protocol tcp '+(virtual?virtual+' ':'')+'pool ');
  out.push(Object.freeze({id:group+'-'+key,group,label,text,repair:key==='standard'?null:group+'-'+repair}));
 };
 const queue=(depth=40,time=500,state='enabled')=>'queue-on-connection-limit '+state+
  ' queue-depth-limit '+depth+' queue-time-limit '+time;
 add('queue','standard','Queue with a depth of 40 and time limit of 500',queue());
 add('queue','off','Disable queuing but retain its limits',queue(40,500,'disabled'));
 add('queue','toggle','Enable queuing with inherited limits','queue-on-connection-limit enabled');
 add('queue','none','Remove explicit member connection limits',queue(),'',false);
 add('queue','empty','Set both queue limits to zero',queue(0,0));
 add('queue','bad','Use an unknown queue toggle',queue(40,500,'invalid'));
 add('queue','depth-only','Set only a queue depth','queue-depth-limit 40');
 add('queue','time-only','Set only a queue time','queue-time-limit 500');
 const numbers=[-1,0,1,255,256,65535,65536,1000000,2147483647,2147483648,4294967295,4294967296];
 for(const value of numbers){
  add('queue','depth-'+value,'Set queue depth to '+value,queue(value));
  add('queue','time-'+value,'Set queue time to '+value,queue(40,value));
 }
 const ramp=(time,tries)=>'slow-ramp-time '+time+' reselect-tries '+tries+' service-down-action reselect';
 add('ramp','standard','Use 30 seconds and two reselection attempts',ramp(30,2));
 add('ramp','queue','Combine ramp, retries and queue limits',ramp(30,2)+' '+queue());
 add('ramp','disabled','Set ramp and retries to zero',ramp(0,0));
 add('ramp','retry-only','Configure retries without a down action','reselect-tries 2');
 add('ramp','ramp-only','Configure only a slow ramp','slow-ramp-time 30');
 for(const value of numbers){
  add('ramp','slow-'+value,'Set slow ramp to '+value,ramp(value,2));
  add('ramp','retry-'+value,'Set reselection attempts to '+value,ramp(30,value));
 }
 const down=(action,tries=2)=>'service-down-action '+action+' reselect-tries '+tries;
 add('actions','standard','Use the pool reselection policy',down('reselect'));
 for(const pool of ['none','drop','reset','reselect','invalid']){
  const standard=pool==='invalid'?'standard':pool+'-none';
  for(const vip of ['none','drop','reset','reselect','invalid']){
   const key=pool+'-'+vip;
   add('actions',key,'Pool '+pool+' with virtual server '+vip,down(pool),'service-down-immediate-action '+vip,true,
    key===standard?'standard':standard);
  }
  add('actions',pool+'-queue','Queue connections with pool action '+pool,queue()+' '+down(pool));
  add('actions',pool+'-zero','Set zero retries with pool action '+pool,down(pool,0));
 }
 return Object.freeze(out);
}
