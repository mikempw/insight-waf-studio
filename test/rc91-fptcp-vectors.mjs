import {profileOrders} from './rc91-fporder-vectors.mjs';

export function fptcpVectors(){
 if(arguments.length)throw Error('Fixed orders only');
 return profileOrders('fptcp');
}
