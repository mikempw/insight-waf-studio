// Synthetic pre-edit inventory. The VEs only see the complete staged batch.
import {labBase} from './rc91-tmsh.mjs';
import {editVectors} from './rc91-edit-vectors.mjs';
export const editBaseline=labBase+editVectors()[0].commands.map(line=>{
 const [,object,body]=/^create (ltm (?:node|pool|virtual) \/Common\/qa_[a-z_]+) (.+)$/.exec(line);
 return object+' { '+body.replace(/(profiles|members) add \{/g,'$1 {')+' }';
}).join('\n')+'\n';
