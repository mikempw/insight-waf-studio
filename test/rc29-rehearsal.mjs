// Independent checks for the fixed two-network fixture. No device transport.
import {createHash} from 'node:crypto';
import {dual,dualTls,dualUndo} from './rc29-network.mjs';

// Fixed untagged VE interfaces only. Customer commands never enter this transform.
const allocated=commands=>Object.freeze(commands.map(line=>line.replace(/ tag 329[01] /,' ')));
export const autoDual=allocated(dual),autoTls=allocated(dualTls);

export function recoveryTable(commands=dual,inverse=dualUndo){
 if(createHash('sha256').update(JSON.stringify([commands,inverse])).digest('hex')!==
   (commands===autoDual?'a7d9525bc68964a6c1683756d6b286cf18d2d831b31f0127c51533f93aa6c23a':
    commands===autoTls?'8227715ada80a926b9d71ca843aedd3de9fcc450ee546999da27192c17e53f95':
    commands===dualTls?'a0514eb75994483495cb747c3abaa8cf444a0910e2995b6c45a671c2fce76a94':'421161c7b732efc459d71ee0ef3356c44b7049f6455d45a91f98bff7ea0e2b31'))throw Error('Fixture changed');
 const names=new Set();
 const table=[[]];
 for(const command of commands){
   const key=command.split(' ').slice(1,4).join(' ');
   names.add('delete '+key);
   const prefix=inverse.filter(line=>names.has(line));
   if(prefix.length!==table.length)throw Error('Missing inverse');
   table.push(prefix);
 }
 return table;
}

// Model the actual cleanup order separately from the Rust verifier.
export function proveSequence(run,commands=dual,inverse=dualUndo){
 const table=recoveryTable(commands,inverse);
 for(let n=1;n<table.length;n++){
   const r=run(commands.slice(0,n).join('\n'));
   if(r.status!=='PASS'||r.staged_count!==n||r.baseline_objects!==1||
      r.rollback_gate?.verified!==true||r.generated_rollback?.matches_baseline!==true||
      r.generated_rollback.script!==table[n].join('\n')+'\n'||
      !['REVIEW','READY_FOR_REVIEW'].includes(r.change_report?.decision))throw Error('Recovery withheld at '+n);
 }
 return table;
}
