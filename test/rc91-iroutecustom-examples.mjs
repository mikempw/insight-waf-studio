// Independent replay controls. Keep them separate from the editor presets.
import {iroutesExamples} from '../public/rc91-iroutes-examples.mjs';

const selected=new Set(['standard','https','no-http','missing-pool','missing-rule','member','detached-pool','no-default']);
export function iroutecustomExamples(){
 if(arguments.length)throw Error('Fixed controls only');
 return Object.freeze(iroutesExamples().filter(r=>selected.has(r.key)).map(r=>Object.freeze({
  ...r,id:'a2-'+r.id,
  text:r.text.replaceAll('ir91_main','api92_origin').replaceAll('ir91_shop','api92_catalog')
   .replaceAll('ir91_choose','api92_route').replaceAll('ir91_vip','api92_service').replaceAll('ir91_absent','api92_other')
   .replaceAll('shop.example.invalid','orders.example.invalid').replaceAll('"/shop"','"/v2"')
   .replaceAll('192.0.2.81','192.0.2.181').replaceAll('192.0.2.82','192.0.2.182')
   .replaceAll('192.0.2.83','192.0.2.183').replaceAll('198.51.100.98:80 ','198.51.100.198:8081 ')
   .replaceAll('198.51.100.98:443 ','198.51.100.198:8443 ').replaceAll(':8080',':9080')
 })));
}
