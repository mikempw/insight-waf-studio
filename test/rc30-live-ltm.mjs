import {dual,dualUndo} from './rc29-network.mjs';
import {createHash} from 'node:crypto';

// Each alternative replaces the last listener of the same isolated lab.
// The two proposals must never be installed together.
export const listeners=Object.freeze({
 source:dual[7].replace('source-address-translation','persist replace-all-with { /Common/source_addr { default yes } } source-address-translation'),
 fast:dual[7].replace('/Common/tcp { context all } /Common/http { context all }','/Common/fasthttp { context all }')
});
export function fixture(key){
 if(!Object.hasOwn(listeners,key))throw Error('Unknown fixture');
 return Object.freeze([...dual.slice(0,7),listeners[key]]);
}
export const pins=Object.fromEntries(Object.keys(listeners).map(k=>[k,createHash('sha256').update(JSON.stringify([fixture(k),dualUndo])).digest('hex')]));
