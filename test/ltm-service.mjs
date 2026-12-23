import {createHash} from 'node:crypto';
import {buildInputs} from './ltm-inputs.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
export const {serviceCases,variantCases,webCases,serviceDigest,variantDigest,webDigest}=buildInputs(sha);
