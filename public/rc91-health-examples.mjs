// Fixed validation-only declarations. The three members serve plain HTTP.
import {priorityExamples} from './rc91-priority-examples.mjs';

export function healthExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const base=priorityExamples().find(r=>r.id==='minimum-1').text.replaceAll('tier91','health91');
 const out=[],prefix='/Common/health91_';
 for(const group of ['builtin','custom','chain']){
  const builtin=group==='builtin',derived=group==='chain';
  const http=builtin?'/Common/http':prefix+'http',tcp=builtin?'/Common/tcp':prefix+'tcp';
  const check=derived?prefix+'child':http;
  const third=builtin?'/Common/https':derived?http:prefix+'other';
  const defs=builtin?[]:[
   'ltm monitor http '+http+' { defaults-from /Common/http interval 5 timeout 16 }',
   'ltm monitor tcp '+tcp+' { defaults-from /Common/tcp interval 5 timeout 16 }',
   'ltm monitor http '+(derived?check:third)+' { defaults-from '+(derived?http:'/Common/http')+' interval 10 timeout 31 }'
  ];
  const both=check+' and '+tcp;
  const pair=check+' '+tcp;
  const trio=pair+' '+third;
  const min=(count,list)=>'min '+count+' of { '+list+' }';
  function add(key,label,expression,options={}){
   const declarations=options.defs??defs;
   let service=base.replace(' monitor /Common/http ',expression?' monitor '+expression+' ':' ');
   if(options.field)service=service.replace('priority-group 10 }','priority-group 10 monitor '+options.field+' }');
   if(options.node)service=service.replace('address 192.0.2.51 }','address 192.0.2.51 monitor '+options.node+' }');
   const text=(options.late?[service.trimEnd(),...declarations]:[...declarations,service.trimEnd()]).join('\n')+'\n';
   out.push(Object.freeze({id:group+'-'+key,group,label,text,repair:key==='standard'?null:group+'-standard'}));
  }
  add('standard','Require HTTP and TCP',both);
  add('single','Require only HTTP',check);
  add('opposite','List TCP before HTTP',tcp+' and '+check);
  add('any','Require one of two checks',min(1,pair));
  add('every','Require two of two checks',min(2,pair));
  add('majority','Require two of three checks',min(2,trio));
  add('all','Require all three checks',both+' and '+third);
  add('zero','Set the minimum to zero',min(0,pair));
  add('excess','Require three of two checks',min(3,pair));
  add('negative','Set a negative minimum',min(-1,pair));
  add('conjunction','Use and inside a minimum list',min(1,both));
  add('bare','Omit of in the minimum expression','min 1 { '+pair+' }');
  add('one','Use a minimum with one listed check',min(1,check));
  add('repeat','Repeat one check in a conjunction',check+' and '+check);
  add('repeated-list','Require two copies of one check',min(2,check+' '+check));
  add('repeated-majority','Repeat a check in a three-entry list',min(2,pair+' '+check));
  add('missing','Reference an undeclared second check',check+' and '+prefix+'missing');
  add('missing-list','Reference an undeclared optional check',min(1,check+' '+prefix+'missing'));
  add('short','Use short names for both checks',both.replaceAll('/Common/',''));
  add('mixed','Use short and qualified forms of the same check',check+' and '+check.slice(8));
  add('member','Override the first member with TCP',both,{field:tcp});
  add('member-none','Disable the first member check',both,{field:'none'});
  add('member-missing','Use an undeclared member override',both,{field:prefix+'missing'});
  add('member-min','Give the first member a separate minimum',both,{field:min(1,pair)});
  add('node','Add a node-level TCP check',both,{node:tcp});
  add('node-missing','Reference an undeclared node check',both,{node:prefix+'missing'});
  if(!builtin){
   add('late','Declare monitors after the service',both,{late:true});
   add('parent','Reference an undeclared HTTP parent',both,{defs:defs.map(s=>s.replace('defaults-from /Common/http ','defaults-from '+prefix+'missing '))});
   add('wrong-kind','Set the HTTP parent to a TCP monitor',both,{defs:defs.map(s=>s.replace('defaults-from /Common/http ','defaults-from '+tcp+' '))});
   add('self','Make the HTTP monitor its own parent',both,{defs:defs.map(s=>s.replace('defaults-from /Common/http ','defaults-from '+http+' '))});
  }else{
   add('omit','Omit the pool monitor','');
   add('none','Explicitly disable pool checks','none');
   add('default','Use default as a pool check','default');
   add('incomplete','End a conjunction without the second name',check+' and');
   add('either','Join monitors with or',check+' or '+tcp);
  }
 }
 return Object.freeze(out);
}
