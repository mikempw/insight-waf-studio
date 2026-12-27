// One-time observation of the fixed test objects during a scoped trial.
// Keep all appliance text on the appliance and emit only enumerated labels.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
const fields=['cert','key','defaults-from','inherit-ca-certkeychain','inherit-certkeychain','cert-key-chain','chain','passphrase','usage','app-service','options','ciphers','mode','renegotiation','proxy-ssl','cache-size','cipher-group','ssl-forward-proxy','proxy-ca-cert','proxy-ca-key','ca-file','cert-extension-includes','cert-lifespan','authentication','unclean-shutdown','sni-default','sni-require','session-ticket','cert-lookup-by-ipaddr-port','client-cert-ca','dynamic-record-sizing','ssl-sign-hash','alert-timeout','secure-renegotiation','server-name','session-ticket-timeout','cert-key-chain-default','bypass-on-client-cert-fail','allow-non-ssl'];
export async function observeProfiles(guest){
 const child=spawn('/usr/bin/ssh',[...guest,'bash -s'],{stdio:['pipe','pipe','ignore'],timeout:65000});
 const closed=once(child,'close');
 child.stdin.on('error',()=>{});
 let out='';
 child.stdout.on('data',b=>{out=(out+b).slice(0,2048)});
 child.stdin.end(`set -eo pipefail
sleep 12
for i in {1..30}; do
 if tmsh -q -c 'cd /; list ltm profile client-ssl recursive; list ltm profile server-ssl recursive' </dev/null | awk '
 BEGIN{split("${fields.join(' ')}",a," ");for(i in a)known[a[i]]=1}
 /^ltm profile /{matchname=($4 ~ /^\\/?Common\\/studio_trial_(client|server|cert)$/);if(matchname){n++;print "OBJECT"};next}
 matchname && $1!="}" && NF{
  value="OTHER"
  if($2~/^\\/?Common\\/(clientssl|serverssl|default\\.crt|default\\.key)$/)value="EXPECTED"
  if($2~/^(true|false|none|enabled|disabled|RSA|all)$/)value=$2
  if($2=="{")value="OPEN"
  print (($1 in known)?$1:"UNKNOWN"),value
 }
 END{exit n!=3}'; then exit 0; fi
 sleep 1
done
exit 1
`);
 const [status]=await closed;
 if(status!==0)return ['NO_OBSERVATION'];
 return out.trim().split('\n').map(line=>{
  const [key,value]=line.split(' ');
  if(key==='OBJECT')return key;
  if(![...fields,'UNKNOWN'].includes(key)||!/^(OTHER|EXPECTED|true|false|none|enabled|disabled|RSA|all|OPEN)$/.test(value))return 'UNCONFIRMED';
  return key+'_'+value;
 });
}
