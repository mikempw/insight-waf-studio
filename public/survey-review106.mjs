// Recorded lab findings for example configurations on TMOS 17.5.1.6.
// The 1.06 surveys discarded transactions. Later 1.07 trials tested separate
// commits and inverses on dedicated copies. These summaries never inspect
// a draft, issue a command or decide whether a device may be changed.
import {extendedQualified,moduleScoped} from './extended-operations.mjs';

const entries=new Map();
function note(module,task,outcome,remedy){
 entries.set(module+'/'+task,Object.freeze({outcome,remedy}));
}

const combined='Both lab VEs accepted creation alone. MCPD rejected creation and deletion together with 01020036:3. All four combinations of absolute and relative names gave the same result.';
note('ltm-dns','Cache',combined,
 'Both VE copies restored the detached transparent cache by separate deletion. Check references in the partition and full inventory. Verify cache hits and expiry before attaching a profile.');
note('ltm-dns','Resolver',combined,
 'Both VE copies restored the detached resolver with route domain 0 by separate deletion. Check DNS profile references, forwarding and the original DNS answers.');
note('app','Application service',combined,
 'On both VE copies, a separate delete at the generated path restored the empty service and folder to their original absent state. Check ownership and dependencies. Populated templates require a separate test.');

const inline='TMSH on both VEs reported a syntax error during staging for three inline iRule spellings. The quoted body reached validation on both VEs. Both returned failure messages without a confirmed MCPD code. There was no MCPD verdict for these commands.';
for(const [module,task] of [['ltm','iRule'],['irules','Rule reference']]){
 note(module,task,inline,
  'Both VEs accepted the detached HTTP_REQUEST example as a configuration file. Check event context, dependencies and removal before use.');
}
note('irules','Rule attachment','The survey did not test attachment to an existing virtual server. Both VEs rejected a new listener without its referenced rule (01070341:3) and accepted the pair.',
 'Use an existing return-only HTTP_REQUEST rule and a TCP virtual server with the default TCP and HTTP profiles and no rules attached. Check that rollback clears the attachment, keeps the original rule and restores the original traffic behavior.');

const paired='A separate APM test accepted the linked pair but MCPD rejected the combined reversal with 01070295:3.';
note('apm','Access policy','MCPD rejected the standalone policy on the APM VE with 01071c08:3. '+paired,
 'Both VE copies restored a separate linked example. Check all generated objects and remove the profile before the policy. Verify session recovery in an APM lab.');
note('apm','Access profile','MCPD rejected the unlinked profile on the APM VE with 01071146:3. '+paired,
 'Both VE copies restored the tested pair by separate profile-first removal. Check policy and log settings, then test existing and new sessions.');

const staged='TMSH stopped the example during staging on both VEs. The survey has no MCPD verdict.';
note('gtm','DNS pool',staged,
 'Confirm DNS provisioning and the GTM A pool namespace. Check the fallback address, DNS responses and restoration before using this pool.');
note('gtm','Data center',staged,
 'Confirm DNS provisioning and access to GTM data centers. Verify the site starts absent, remains empty and can be removed without changing another site.');
note('gtm','Wide IP','Neither lab profile exposed GTM A pools. The survey did not test this Wide IP.',
 'Confirm DNS provisioning and the referenced A pool. Check pool order, answer selection, fallback and restored answers.');
note('gtm','DNS listener','Both GTM and LTM copies accepted the listener command with its VLAN during validation. Both rejected a missing VLAN (01070335:3), missing DNS profile (01020036:3) and duplicate listener (01020066:3). The combined creation and removal did not pass.',
 'Confirm the VLAN, address and DNS and UDP profiles. Validate the inverse on the committed state in an isolated sandbox. Test queries over UDP and TCP before and after removing the listeners.');
note('lc','Link',staged,
 'Both VEs rejected the file without its data center (01070178:3) and accepted the pair. This preview includes only the link. Confirm the data center exists, then check router ownership, withdrawal and restoration.');

note('afm','Address list','The ASM VE validated the example and its combined inverse. The APM VE stopped during staging.',
 'Check AFM provisioning and list membership. Verify dependent rules and removal with a controlled traffic test.');
const firewall='Both VEs stopped the description-only example during staging. The populated rules have no paired survey result.';
note('afm','Rule list',firewall,
 'Confirm AFM provisioning and the source address list. Check rule order, allowed and denied traffic, and recovery before removing that list.');
note('afm','Firewall policy',firewall,
 'Resolve AFM address lists and rule lists before the policy. Check policy bindings, allowed and denied traffic, then verify recovery in reverse order.');
for(const [module,task] of [['afm','DoS profile'],['security','DoS protection']]){
 note(module,task,'The ASM VE accepted creation alone. MCPD rejected the combined reversal with 01070295:3 for all four name combinations. The APM VE stopped during staging.',
  'Both VE copies restored the detached profile by separate deletion with APM, ASM and LTM active. Verify DoS provisioning, listener settings and traffic protection separately.');
}

note('security','Logging profile','The ASM VE validated the detached profile and its combined inverse. The APM VE stopped during staging.',
 'Check ASM provisioning, profile dependencies and log destinations. Verify event delivery and recovery separately. System remote logging uses a different setting.');
note('swg','URL filter','The APM VE validated the example and its combined inverse. The ASM VE stopped during staging.',
 'Both VE copies restored the detached APM URL filter. Confirm SWG provisioning and category bindings. Test allowed and denied URLs, audit events and restored behavior.');
note('avr','Analytics profile',staged,
 'Confirm AVR provisioning and the parent analytics profile. Verify sampling and reporting, then check that removal restores the original service.');
const syntax='Both original profiles reported an unexpected token during staging. There is no MCPD verdict for the command.';
note('fps','Protection profile',syntax,
 'Both VEs accepted the detached profile example as a file. Confirm FPS provisioning and visibility. Test a controlled alert, a clean request and recovery of the previous alert route.');
note('pem','Enforcement policy',syntax+' On a temporary copy, provisioning passed but TMSH reported ModuleNotLicensed and the log identified PEM. No policy was submitted.',
 'Both VEs accepted the file example with a gate rule. Check the PEM entitlement before provisioning. Confirm subscriber policy dependencies. Check matched, unmatched and expired sessions before and after restoration.');
note('cgnat','Translation settings',syntax,
 'Both VEs accepted the file with 4000-5000. The colon form was inconclusive. Confirm CGNAT provisioning and the translation pool. Verify member ranges, port allocation, connection limits and release after removal.');
note('cgnat','LSN pool',syntax,
 'Both VEs accepted the member range example as a file. Confirm CGNAT provisioning and a nonoverlapping member range. Check address allocation, translation and release before relying on recovery.');

note('analytics','Telemetry export','Both VEs validated the edit and combined inverse. An earlier first-use test left an empty analytics stanza after reversal.',
 'Both VEs also accepted the settings and defaults as separate file checks. Check that the original analytics stanza exists. Preserve all three export settings and verify receiver delivery, cessation and exact restoration.');

const empty='Both VEs validated the empty object and its combined inverse in discarded transactions.';
note('cm','Traffic group',empty,
 'Keep the group detached. Confirm no traffic ownership or HA order and verify complete removal before considering failover separately.');
note('cm','Device group',empty,
 'Use a new empty sync-only group. Check membership, trust and synchronization state before and after recovery.');
note('auth','Partition',empty,
 'Use a new empty partition. Check the generated folder and default route domain. Verify removal leaves the original access assignments intact.');
note('sys','DNS resolvers','The add and delete test was inconclusive. Both VEs validated replacement and the combined inverse.',
 'Capture the original resolver list. Check name resolution and verify restoration of that exact list in a lab.');
note('urldb','Database settings','Both VEs validated disabling downloads and the combined inverse in discarded transactions.',
 'Confirm the schedule is enabled first. Check licensing and verify the original schedule and update behavior after restoration.');

// Preserve the earlier two-profile findings for diagnostics. Eligibility
// on a different profile never changes a recorded staging outcome.
export function originalSurveyReview(module,task){
 if(typeof module!=='string'||typeof task!=='string'||module.includes('/')||task.includes('/'))return null;
 return entries.get(module+'/'+task)??null;
}

export const moduleRequirement='Requires a Standalone BIG-IP on TMOS 17.5.1.6 build 0.0.25. Only AFM, ASM, AVR, GTM and LTM may be active, all at nominal level.';
const moduleNotes=new Map([
 ['gtm/Data center','Create an empty site. Server links and site failover need separate testing.'],
 ['gtm/DNS pool','Create one fallback IPv4 pool. Test DNS answers independently. Remove any Wide IP reference before undoing the pool.'],
 ['gtm/Wide IP','Choose an existing fallback IPv4 pool. Review the Wide IP separately and roll it back before the pool. Check DNS answers independently.'],
 ['afm/Address list','Create a single-address list. Remove any referencing rules before undoing it.'],
 ['afm/Rule list','Use the existing single-address list. Roll back any referencing policy before removing the rule list.'],
 ['afm/Firewall policy','Use the existing rule list and its address list. Verify traffic enforcement separately. Remove the detached policy first.'],
 ['avr/Analytics profile','Create a detached profile inheriting /Common/analytics. Check event collection and reporting separately.'],
 ['security/Logging profile','Create a detached security logging profile. Verify event delivery separately. This does not configure system syslog.']
]);
export function moduleGuidance(module,task){
 return moduleScoped(module,task)?moduleNotes.get(module+'/'+task):null;
}

export function surveyReview(module,task){
 return extendedQualified(module,task)?null:originalSurveyReview(module,task);
}
