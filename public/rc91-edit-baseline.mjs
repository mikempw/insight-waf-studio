// Synthetic pre-edit inventory. The VEs only see the complete staged batch.
import {labBase} from './rc91-tmsh.mjs';
import {editVectors} from './rc91-edit-vectors.mjs';
export const serviceBaseline=commands=>labBase+commands.slice(0,4).map(line=>{
 const [,object,body]=/^create (ltm (?:node|pool|virtual) \/Common\/qa_[a-z_]+) (.+)$/.exec(line);
 return object+' { '+body.replace(/(profiles|members) add \{/g,'$1 {')+' }';
}).join('\n')+'\n';
export const editBaseline=serviceBaseline(editVectors()[0].commands);
