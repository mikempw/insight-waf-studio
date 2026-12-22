import {dual,dualUndo} from './rc29-network.mjs';
import {createHash} from 'node:crypto';
export const priority=dual.map(c=>c.includes('ltm pool')?c.replace('members add','min-active-members 1 members add').replace('qa_backend_a:8443','qa_backend_a:8443 { priority-group 10 }').replace('qa_backend_b:8443','qa_backend_b:8443 { priority-group 5 }'):c);
export const identity=createHash('sha256').update(JSON.stringify([priority,dualUndo])).digest('hex');

export const priority6=priority.map(c=>c
 .replace('198.18.77.1/29','2001:db8:77::1/64')
 .replace('198.18.78.1/29','2001:db8:78::1/64')
 .replace('198.18.78.4','2001:db8:78::4')
 .replace('198.18.78.5','2001:db8:78::5')
 .replace('198.18.77.3:80','2001:db8:77::3.80')
 .replace('198.18.77.0/29','2001:db8:77::/64'));
export const identity6=createHash('sha256').update(JSON.stringify([priority6,dualUndo])).digest('hex');
