import {createHash} from 'node:crypto';
// Distinct declarations without a safe delete-only diagnostic inverse.
// Empty-lab verify-merge only. None of these settings are applied.
const declarations={
 ntp:'sys ntp { servers { time.example.invalid } }',
 group:'cm device-group /Common/qa_group { type sync-only }',
 tenant:'auth partition qa_tenant { description qa }',
 app:'sys application service /Common/qa_app { template none }',
 sslo:'sys provision sslo { level nominal }',
 analytics:'analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }',
 schedule:'sys url-db download-schedule urldb { status false }'
};
const digest=text=>createHash('sha256').update(text).digest('hex');
export const platform=Object.freeze(Object.entries(declarations).map(([module,line],index)=>{
 const text=line+'\n';
 return Object.freeze({module,index,text,sha256:digest(text)});
}));
export const platformPin=digest(JSON.stringify(platform));
