import {fastpathExamples} from './rc91-fastpath-examples.mjs';
import {fpcontrolExamples} from './rc91-fpcontrol-examples.mjs';

// Keep the two source catalogs distinct even where their stacks coincide.
// The trial protocol accepts alphabetic IDs and local QA object names only.
export function faststackVectors(){
 if(arguments.length)throw Error('Fixed transport controls only');
 const rows=[];
 for(const [source,catalog,from,to] of [
  ['fastpath',fastpathExamples,'fplab_','qa_fp_'],
  ['fpcontrol',fpcontrolExamples,'fpcontrol_','qa_ctl_']
 ]){
  for(const {id:key,group,text} of catalog()){
   const id=key.replace('h2','htwo');
   const commands=text.replaceAll(from,to).trimEnd().split('\n').map(line=>{
    const [,kind,body]=/^(ltm (?:node|pool|profile client-ssl|virtual) \/Common\/qa_[a-z_]+) \{ (.*) \}$/.exec(line);
    return 'create '+kind+' '+body.replace('profiles {','profiles add {')
     .replace('persist {','persist replace-all-with {')
     .replace(/members \{ (\/Common\/qa_[a-z_]+:443) \{ \} \}/,'members add { $1 }');
   });
   rows.push(Object.freeze({id,group,source,key,commands:Object.freeze(commands)}));
  }
 }
 return Object.freeze(rows);
}
