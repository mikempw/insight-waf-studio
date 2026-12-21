// Suggested checks are not appliance outcomes. Never infer support from a namespace.
const actions=[
 ['apm policy access-policy','Review every branch and terminal action. Check session results before and after restoring the policy.'],
 ['apm profile access','Resolve the access policy and log setting. Verify the listener association and a complete test session.'],
 ['apm resource webtop','Verify assignment and visibility for a test session. Retain the previous assignments.'],
 ['apm aaa ldap','Use an isolated directory and secret reference. Verify authentication and restore the original provider binding.'],
 ['analytics global-settings','Record current analytics settings. Verify reporting continuity and restore the captured values.'],
 ['sys url-db download-schedule','Review the download window and restore the previous schedule. Keep external downloads disabled during offline tests.'],
 ['ltm lsn-pool','Check translation ranges, routes, port utilization and return traffic. Restore the original pool association.'],
 ['pem policy','Verify subscriber classification and rule precedence with test traffic before restoring the prior policy.'],
 ['ltm profile analytics','Check profile inheritance and reporting from the attached service. Restore its previous profile.'],
 ['sys provision','Confirm entitlements and available memory. Use a recovery checkpoint and verify module health after restart.'],
 ['security anti-fraud profile','Verify profile attachment, event delivery and restoration with a test application.'],
 ['security dos profile','Verify thresholds and enforcement mode in isolation. Check service health after restoring the prior profile.'],
 ['apm url-filter','Verify category matching and access decisions for test URLs. Restore the previous filter.'],
 ['sys url-db url-category','Check local category membership and lookup results before and after reversal.'],
 ['security firewall policy','Verify rule order and staged versus enforced attachment. Restore the prior attachment before deleting the policy.'],
 ['security firewall rule-list','Resolve address lists and rule order. Test both permitted and denied flows before and after reversal.'],
 ['sys ntp','Check time source reachability and offset without changing the clock. Retain the original server list.'],
 ['cm device-group','Verify trust, sync direction and peer health. Require a recovery checkpoint for each peer.'],
 ['auth partition','Check administrative roles and object ownership. Preserve an independent recovery account.'],
 ['sys application service','Inspect service ownership and generated objects. Restore with the owning application mechanism.'],
 ['security log profile','Check destination and delivery with a synthetic event. Restore the previous listener binding.'],
 ['vcmp guest','Verify host capacity, guest placement and backup restoration on a compatible test platform.']
];
export function actionFor(object){
 return actions.find(([kind])=>object===kind||object.startsWith(kind+' '))?.[1];
}
