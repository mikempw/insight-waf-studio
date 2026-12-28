import {operations as access,reviewOnly} from './access-operations.mjs';
import {operations as afm} from './afm-operations.mjs';
import {operations as dns} from './dns-operations.mjs';
import {operations as ltm} from './ltm-operations.mjs';
import {operations as platform} from './platform-operations.mjs';
import {operations as shared} from './shared-operations.mjs';
import {operations as system} from './system-operations.mjs';

const catalog=[...access,...afm,...dns,...ltm,...platform,...shared,...system,...reviewOnly];
export const extendedOperation=(module,task)=>catalog.find(o=>o.module===module&&o.task===task);
const samples=[
 ['ltm-dns','DNS profile'],
 ['sys-file','Chain reference'],
 ['sys','NTP','198.18.78.4'],
 ['sys','Logging','198.18.78.5'],
 ['urldb','Category']
];
export const extendedSamples=Object.freeze(samples.map(([module,task,value])=>{
 const op=extendedOperation(module,task);
 return op.compile({...op,value:value??op.value});
}));
// Separate cohort. These samples carry no authority to deploy.
const additional=[
 ['sys','DNS resolvers','198.18.78.4'],['urldb','Database settings'],
 ['cm','Traffic group'],['cm','Device group'],['auth','Partition']
];
export const additionalSamples=Object.freeze(additional.map(([module,task,value])=>{
 const op=extendedOperation(module,task);
 return op.compile({...op,value:value??op.value});
}));
// A preview cannot authorize a deployment. The controller independently
// checks all six appliance observations and recomputes the inverse.
export const extendedQualified=(module,task)=>[...samples,...additional].some(([m,t])=>module===m&&task===t);
