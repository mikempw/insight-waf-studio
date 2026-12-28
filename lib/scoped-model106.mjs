// One typed extension at a time. The controller's evidence gate is separate
// from this registry, which also serves the isolated qualification runner.
import * as prior from './extended-model.mjs';
import {settingsRow,settingsUndo,settingsReadback,settingsQualify} from './settings-model106.mjs';
import {emptyRow,emptyUndo,emptyReadback,emptyQualify} from './empty-model106.mjs';

function empty(row){
 const {extension,...parsed}=row;
 if(extension!==true)throw Error('EMPTY_ROW');
 return parsed;
}
export function extendedRow(command){
 const row=prior.extendedRow(command);
 if(row)return row;
 const setting=settingsRow(command);
 if(setting&&setting.kind!=='analytics global-settings')return setting;
 const candidate=emptyRow(command);
 return candidate?{...candidate,extension:true}:null;
}
export function extendedUndo(row,command){
 if(row.candidateOnly)return emptyUndo(empty(row),command);
 if(settingsRow(row.command))return settingsUndo(row,command);
 return prior.extendedUndo(row,command);
}
export function extendedQualify(rows,raw){
 if(rows.length!==1)throw Error('EXTENDED_SINGLE_OPERATION');
 const [row]=rows;
 if(row.candidateOnly)return emptyQualify([empty(row)],raw);
 if(settingsRow(row.command))return settingsQualify(rows,raw);
 return prior.extendedQualify(rows,raw);
}
export function extendedReadback(row,raw,undo){
 if(row.candidateOnly)return emptyReadback(empty(row),raw,undo);
 if(settingsRow(row.command))return settingsReadback(row,raw,undo);
 return prior.extendedReadback(row,raw,undo);
}
