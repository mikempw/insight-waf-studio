// A historical package check. A digest never grants target authorization.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const pins=Object.freeze({
 deployments:'2a1af364dff3fcbb032a64455002344b822e2869756cc665f02a31391d9bda6a',
 interruptions:'088807a6d9dd88528ce8a4a99b918f87039331581286117ac7aa6c4441280afc',
 retained:'f03d63c4b2119b9728c31fd8bcfd611949cd7fc623da974d80f111c2d962eeaf',
 validation:'d44020193b94aafa820235aa1a96ff6bdf15f50c939ec69413f3e812c945d460',
 drift:'7f724c6adb076a92c86d9e2315838ebbfd525d2a7c37bbb3574aca54a48c2724',
 mixed:'5729cdbaa8af502fc040241e28dc58c326c025a36539e6dd5c491c84a066f1a2',
 browser:'1a3afc14d7eb2a555e8fc8b9566bf9e4058679956698f9a189939500538d1582'
});
export const reports=Object.freeze(Object.keys(pins).map(key=>'evidence/studio-106-'+key+'.json'));
export function paired106(root=new URL('../',import.meta.url)){
 try{
  return Object.values(pins).every((pin,i)=>{
   const body=readFileSync(new URL(reports[i],root),'utf8').replaceAll('\r\n','\n');
   return createHash('sha256').update(body).digest('hex')===pin;
  });
 }catch{return false}
}
