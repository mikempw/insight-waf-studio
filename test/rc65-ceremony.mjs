// Split the read-only VE operation and journal-only signature collection.
// No client-controlled key, executable, command, baseline or release switch.
import {guardedOperation} from './rc59-controller.mjs';
import {labJournal} from './rc57-authority.mjs';
import {installedBroker,disposition} from '../lib/disposition-broker.mjs';
import {prepareDisposition} from '../lib/retirement-handoff.mjs';
import {lstatSync} from 'node:fs';

export async function collectDisposition(inspect,inventory){
 const path=labJournal(),channel=installedBroker();
 if(channel.policy.inventory!==inventory)throw Error('Untrusted inventory');
 const before=lstatSync(path);
 const report=await guardedOperation(path,'review64',inspect);
 const after=lstatSync(path);
 if(before.dev!==after.dev||before.ino!==after.ino||report.source!=='rc58'||
  report.historicalBaselineMatched!==true||report.assessment?.reason!=='MISSING_SIGNED_DISPOSITION')
  throw Error('Reinspection required');
 const {assessment,source,historicalBaselineMatched,...observation}=report;
 await prepareDisposition(path,observation,inventory,channel);
 const current=lstatSync(labJournal());
 if(current.dev!==before.dev||current.ino!==before.ino)throw Error('Reinspection required');
 const outcome=disposition(path,observation,inventory,channel);
 return {result:'INSPECTED',...outcome};
}
