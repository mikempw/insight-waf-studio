import assert from 'node:assert/strict';
import {diagnose} from './drift-diagnosis.mjs';

export function diagnoseUpdates(target,first,runtime,last){
 assert.equal(first,last);
 const cut=first.lastIndexOf('\n');
 const line=first.slice(cut+1);
 assert.match(line,/^SIGNALS (?:[0-9]|1[0-9])(?: (?:0|[1-9]\d{0,6})){4}$/);
 const [sources,matchingLines,resolutionErrors,transportErrors,tlsErrors]=line.split(' ').slice(1).map(Number);
 assert.ok(matchingLines<=sources*1048576);
 for(const count of [resolutionErrors,transportErrors,tlsErrors])assert.ok(count<=matchingLines);
 const raw=first.slice(0,cut);
 return {...diagnose(target,raw,runtime,raw),
  updateLog:{sources,matchingLines,resolutionErrors,transportErrors,tlsErrors}};
}
