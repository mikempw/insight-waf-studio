// One-factor controls for the original rejected Deny service. These are
// validation-only declarations without directory or authentication inputs.
import {accessExamples} from './rc91-access-examples.mjs';
export function accessfixExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const originals=accessExamples(),rows=[];
 for(const group of ['access','hook','waf']){
  const standard=originals.find(r=>r.id===group+'-standard').text;
  const add=(key,label,text)=>rows.push(Object.freeze({group,id:group+'-fix-'+key,label,text}));
  const languages='accept-languages { en } default-language en ';
  const settings=(text,opts)=>text.replace('log-settings {',opts+'log-settings {');
  const ltm=text=>text.replace('{ access-policy /Common/path91_policy','{ type ltm-apm access-policy /Common/path91_policy');
  const localized=settings(standard,languages);
  const builtin=standard.split('\n').slice(1).join('\n').replace(' customization-group /Common/path91_ui ',' ');
  add('language','English language settings',localized);
  add('typed','Explicit LTM access type',ltm(standard));
  add('both','LTM access with English settings',ltm(localized));
  add('default','No explicit logout customization',builtin);
  add('localized-default','English with default ending settings',settings(builtin,languages));
  add('classic','Standard logout customization',standard.replace('source modern','source standard'));
  add('classic-localized','Standard customization with English',settings(standard.replace('source modern','source standard'),languages));
  const extras=['logout','eps','errormap','framework-installation','general-ui'];
  let full=ltm(localized);
  for(const type of extras){
   const name='/Common/path91_'+type.replaceAll('-','_');
   const field=type==='logout'?'customization-group':type+'-group';
   full='apm policy customization-group '+name+' { source modern type '+type+' }\n'+
    settings(full,field+' '+name+' ');
  }
  add('full','Separate profile customization groups',full);
 }
 return Object.freeze(rows);
}
