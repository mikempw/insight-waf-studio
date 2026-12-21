// Restricted to reviewed test fixtures and a blank synthetic baseline.
// No command leaves the in-memory worker or becomes an executable plan.
const tiers=[
 ['ltm virtual','gtm wideip a','gtm wideip aaaa','gtm wideip mx','gtm wideip srv','gtm wideip naptr','gtm wideip cname'],
 ['ltm rule','ltm policy','gtm link','security firewall policy','apm profile access'],
 ['gtm pool a','gtm pool aaaa','gtm pool mx','gtm pool srv','gtm pool naptr','gtm pool cname','ltm pool','asm policy','apm policy access-policy','security firewall rule-list'],
 ['ltm node','ltm profile http','ltm profile dns','ltm profile client-ssl','ltm profile server-ssl','net self','gtm datacenter'],
 ['apm resource webtop','apm aaa ldap','apm url-filter','ltm lsn-pool','ltm profile analytics','pem policy',
  'security anti-fraud profile','security dos profile','sys url-db url-category','security log profile'],
 ['net vlan','ltm monitor https','ltm monitor http','ltm monitor tcp','gtm monitor tcp','gtm monitor http','gtm monitor https']
];
export function teardown(text){
 const commands=[];
 for(const line of text.trimEnd().split('\n')){
  if(line==='}'||line.startsWith(' '))continue;
  const match=/^([a-z0-9 -]+) (\/Common\/[a-zA-Z0-9_.-]+) \{/.exec(line);
  if(!match)return null;
  const rank=tiers.findIndex(group=>group.includes(match[1]));
  if(rank<0)return null;
  commands.push([rank,'delete '+match[1]+' '+match[2]]);
 }
 return commands.length?commands.sort(([a],[b])=>a-b).map(c=>c[1]).join('\n'):null;
}
