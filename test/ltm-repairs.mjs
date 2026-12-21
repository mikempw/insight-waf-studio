import {createHash} from 'node:crypto';
import * as fixtures from './ltm-service.mjs';
import {buildRepairs} from './ltm-repair-inputs.mjs';
const sha=text=>createHash('sha256').update(text).digest('hex');
export const {repairs,repairCases,repairDigest}=buildRepairs(fixtures,sha);
