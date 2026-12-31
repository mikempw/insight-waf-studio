// One typed extension at a time. The controller's evidence gate is separate
// from this registry, which also serves the isolated qualification runner.
import * as prior from './extended-model.mjs';
import {settingsRow,settingsUndo,settingsReadback,settingsQualify} from './settings-model106.mjs';
import {emptyRow,emptyUndo,emptyReadback,emptyQualify} from './empty-model106.mjs';

import {gtmRow,gtmUndo,gtmQualify,gtmReadback} from './gtm-model106.mjs';
import {afmRow,afmUndo,afmQualify,afmReadback} from './afm-model106.mjs';
import {profilesRow,profilesUndo,profilesQualify,profilesReadback} from './profiles-model106.mjs';

import {carrierRow,carrierUndo,carrierQualify,carrierReadback} from './carrier107.mjs';
import {protectionRow,protectionUndo,protectionQualify,protectionReadback} from './protection107.mjs';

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
 return candidate?{...candidate,extension:true}:gtmRow(command)??afmRow(command)??profilesRow(command)??carrierRow(command)??protectionRow(command);
}
export function extendedUndo(row,command){
 if(row.family==='gtm')return gtmUndo(row,command);
 if(row.family==='afm')return afmUndo(row,command);
 if(row.family==='profiles')return profilesUndo(row,command);
 if(row.family==='carrier')return carrierUndo(row,command);
 if(row.family==='protection')return protectionUndo(row,command);
 if(row.candidateOnly)return emptyUndo(empty(row),command);
 if(settingsRow(row.command))return settingsUndo(row,command);
 return prior.extendedUndo(row,command);
}
export function extendedQualify(rows,raw){
 if(rows.length!==1)throw Error('EXTENDED_SINGLE_OPERATION');
 const [row]=rows;
 if(row.family==='gtm')return gtmQualify(rows,raw);
 if(row.family==='afm')return afmQualify(rows,raw);
 if(row.family==='profiles')return profilesQualify(rows,raw);
 if(row.family==='carrier')return carrierQualify(rows,raw);
 if(row.family==='protection')return protectionQualify(rows,raw);
 if(row.candidateOnly)return emptyQualify([empty(row)],raw);
 if(settingsRow(row.command))return settingsQualify(rows,raw);
 return prior.extendedQualify(rows,raw);
}
export function extendedReadback(row,raw,undo){
 if(row.family==='gtm')return gtmReadback(row,raw,undo);
 if(row.family==='afm')return afmReadback(row,raw,undo);
 if(row.family==='profiles')return profilesReadback(row,raw,undo);
 if(row.family==='carrier')return carrierReadback(row,raw,undo);
 if(row.family==='protection')return protectionReadback(row,raw,undo);
 if(row.candidateOnly)return emptyReadback(empty(row),raw,undo);
 if(settingsRow(row.command))return settingsReadback(row,raw,undo);
 return prior.extendedReadback(row,raw,undo);
}
