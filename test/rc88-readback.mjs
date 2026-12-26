// Fixed, read-only diagnostics. No configuration text, object names from
// device output, or private digests are returned over the control channel.
import {spawnSync} from 'node:child_process';
import {lstatSync,readFileSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {exactFields} from '../lib/incident-review.mjs';

export const namespaces88=Object.freeze([
 'apm profile access','apm aaa ldap','security firewall policy','security firewall rule-list',
 'apm resource webtop','gtm datacenter','gtm pool a','gtm wideip a','ltm profile analytics',
 'ltm lsn-pool','pem policy','security anti-fraud profile','gtm link','apm url-filter'
]);
const settings=[
 ['ntp','sys ntp','servers','servers none'],
 ['analytics','analytics global-settings','offbox-protocol offbox-tcp-addresses offbox-tcp-port',
  'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0'],
 ['schedule','sys url-db download-schedule urldb','status','status true'],
 ['sslo','sys provision sslo','level','level none']
];
const check=ok=>{if(!ok)throw Error('Readback unconfirmed. Preserve both holds.')};
function validate(binding){
 check(exactFields(binding,['host','modules','snapshot'])&&isIPv4(binding.host)&&
  ['asm,ltm','apm,ltm'].includes(binding.modules)&&typeof binding.snapshot==='string'&&
  /^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(binding.snapshot));
}

// These are the additional named families in the existing 1,999 reviews.
// Singleton fields are checked by the four fixed prior queries below.
export const reviewFamilies=Object.freeze([...namespaces88,
 'apm policy access-policy','apm policy agent ending-deny','apm policy customization-group','apm policy policy-item',
 'asm policy','auth partition','cm device-group','gtm monitor http','gtm monitor https','gtm monitor tcp','gtm server',
 ...['aaaa','cname','mx','naptr','srv'].flatMap(t=>['gtm pool '+t,'gtm wideip '+t]),
 'ltm monitor http','ltm monitor https','ltm monitor tcp','ltm node','ltm policy','ltm pool',
 'ltm profile client-ssl','ltm profile dns','ltm profile http','ltm profile server-ssl','ltm rule',
 'ltm snatpool','ltm virtual','net dns-resolver','net self','net vlan','security dos profile',
 'security log profile','sys application service','sys url-db url-category'
].sort());

export function readbackScript88(binding){return listingScript(binding,namespaces88)}
export function reviewListingScript(binding){
 return listingScript(binding,reviewFamilies)
  .replace('\nprior(){','\n'+partitionProbe()+'\nprior(){')
  .replaceAll("; namespace '","; review_namespace '");
}
function listingScript(binding,families){
 validate(binding);
 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 return probe+`
unset LC_ALL
set -eo pipefail
exec 2>/dev/null
bound(){
 local levels current
 levels=$(tmsh -q list sys provision level </dev/null | awk '$1=="sys"{m=$3} $1=="level" && $2!="none"{print m, $2}' | sort | paste -sd, -)
 [ "$levels" = '${binding.modules.split(',').map(m=>m+' nominal').join(',')}' ] || exit 73
 current=$(snapshot </dev/null) || exit 74
 [ "$current" = '${binding.snapshot}' ] || exit 75
}
${namespaceScript88()}
prior(){
 local observed
 if observed=$(tmsh -q -c "list $1 $2" </dev/null | awk -v head="$1" -v expected="$3" '
   {for(i=1;i<=NF;i++) line=line (line?" ":"") $i}
   END{
    if(line==head " { " expected " }") print "MATCH"
    else if(index(line,head " { ")==1 && line~/ }$/) print "DIFFERENT"
    else print "UNKNOWN"
   }'); then echo "$observed"; else echo UNKNOWN; fi
}
analytics_stanza(){
 local result
 if result=$(tmsh -q -c 'cd /; list recursive' </dev/null | awk '
    NF{seen=1}
    /^analytics global-settings([[:space:]]|$)/{
      n++
      if($0=="analytics global-settings { }") empty++
      else if($0~/^analytics global-settings [{]$/ || $0~/^analytics global-settings [{] [^ }].* [}]$/) populated++
    }
    END{
     if(!seen || n>1) print "UNKNOWN"
     else if(!n) print "ABSENT"
     else if(empty) print "EMPTY"
     else if(populated) print "NONEMPTY"
     else print "UNKNOWN"
    }'); then echo "$result"; else echo UNKNOWN; fi
}
bound
${families.map((kind,i)=>"printf 'namespace-"+i+" '; namespace '"+kind+"'").join('\n')}
${settings.map(([name,head,fields,before])=>"printf '"+name+" '; prior '"+head+"' '"+fields+"' '"+before+"'").join('\n')}
printf 'analyticsStanza '; analytics_stanza
bound
echo UNCHANGED
`;
}

export function parseReadback88(output,binding){return parseListing(output,binding,namespaces88)}
export function parseReviewListing(output,binding){return parseListing(output,binding,reviewFamilies)}
function parseListing(output,binding,families){
 validate(binding);
 check(typeof output==='string');
 const lines=output.split('\n');
 check(lines.length===families.length+settings.length+3&&lines.pop()===''&&lines.pop()==='UNCHANGED');
 const take=(expected,allowed)=>{
  const [key,status,...extra]=lines.shift().split(' ');
  check(!extra.length&&key===expected&&allowed.includes(status));
  return status;
 };
 const result={modules:binding.modules,unchanged:true,namespaces:{},settings:{}};
 for(const [i,kind] of families.entries())result.namespaces[kind]=take('namespace-'+i,['READABLE','HIDDEN','UNKNOWN']);
 for(const [name] of settings)result.settings[name]=take(name,['MATCH','DIFFERENT','UNKNOWN']);
 result.settings.analyticsStanza=take('analyticsStanza',['EMPTY','NONEMPTY','ABSENT','UNKNOWN']);
 return result;
}

export function readback(args,binding){
 return parseReadback88(runBound(args,binding,readbackScript88(binding)),binding);
}
export function reviewListing(args,binding){
 return parseReviewListing(runBound(args,binding,reviewListingScript(binding),240000),binding);
}
function runBound(args,binding,input,timeout=90000){
 check(Array.isArray(args)&&args.length===15&&args.every(v=>typeof v==='string'));
 const expected=['-S',args[1],'-oBatchMode=yes','-oProxyCommand=false','-T','-F','/dev/null',
  '-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',args[10],
  '-oNumberOfPasswordPrompts=1','-oPreferredAuthentications=keyboard-interactive','--','root@'+binding.host];
 check(expected.every((s,i)=>args[i]===s)&&/^\/[a-zA-Z0-9_.\/-]+$/.test(args[1])&&
  /^-oUserKnownHostsFile=\/[a-zA-Z0-9_.\/-]+$/.test(args[10]));
 try{
  const socket=lstatSync(args[1]);
  check(socket.isSocket()&&socket.uid===process.getuid()&&!(socket.mode&0o077));
  const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout,
   maxBuffer:4096,stdio:['pipe','pipe','ignore']});
  check(r.status===0);
  return r.stdout;
 }catch{throw Error('Readback unconfirmed. Preserve both holds.')}
}

export function namespaceScript88(){
 return `namespace(){
 local marker
 # Consume all output locally. Only an explicit RC.46 syntax error denotes
 # a hidden namespace. Timeouts, denials and other failures are unknown.
 # Exit zero alone cannot establish visibility. Consume only complete,
 # consistently framed objects of this family, or an empty success.
 if marker=$(tmsh -q -c "list $1" </dev/null 2>&1 | awk -v family="$1" '
    BEGIN{slash=sprintf("%c",92)}
    NR==1 && /^Syntax Error:.*unexpected argument/{hidden=1; next}
    /^[[:space:]]*$/{next}
    {
      if(bad) next
      line=$0
      if(!depth){
        if(index(line,family " ")!=1){bad=1; next}
        line=substr(line,length(family)+2)
        if(line!~/^[-a-zA-Z0-9_.:%~\\/]+[[:space:]]+[{]/){bad=1; next}
        line=substr(line,index(line,"{"))
        objects++
      }else if(line!~/^[[:space:]]/ && line!~/^[}][[:space:]]*$/){bad=1; next}
      if(tolower(line)~/^[[:space:]]*(syntax error:|error:|warning:|permission denied|access denied|[a-f0-9]+:[0-9]+:)/){bad=1; next}
      for(i=1;i<=length(line);i++){
        ch=substr(line,i,1)
        if(ch==slash && quoted){i++; continue}
        if(ch=="\\""){quoted=!quoted; continue}
        if(quoted) continue
        if(ch=="{") depth++
        if(ch=="}"){
          depth--
          if(depth<0 || (!depth && substr(line,i+1)~/[^[:space:]]/)){bad=1; break}
        }
      }
      if(quoted || depth>64) bad=1
    }
    END{
      if(hidden && NR==1) print "HIDDEN"
      else if(!hidden && !bad && !depth && (!NR || objects)) print "READABLE"
      else print "UNKNOWN"
    }'); then
   if [ "$marker" = READABLE ]; then echo READABLE; else echo UNKNOWN; fi
 elif [ "$marker" = HIDDEN ]; then echo HIDDEN
 else echo UNKNOWN
 fi
}`;
}

// The readiness flag can be yes while the license itself is invalid.
// Reduce this command on the VE. Do not return license material.
export const licenseSignalScript=`set -u
export LC_ALL=C
if raw=$(tmsh -q show sys license 2>&1); then ok=1; else ok=0; fi
printf '%s\\n' "$raw" | awk -v ok="$ok" '
 {line=tolower($0)}
 line ~ /(^|[^a-z])(invalid|unlicensed|expired|revoked|not[[:space:]]+(licensed|valid))([^a-z]|$)/ {bad=1}
 line ~ /^[[:space:]]*active modules([[:space:]:]|$)/ {modules++}
 END {print bad ? "INVALID" : (ok && modules==1 ? "MODULE_LIST_ONLY" : "UNKNOWN")}'
`;
export function licenseSignal(args,binding){
 validate(binding);
 const output=runBound(args,binding,licenseSignalScript);
 check(/^(INVALID|MODULE_LIST_ONLY|UNKNOWN)\n$/.test(output));
 return output.trim();
}

// The two digests stay inside the controller process. Neither file contents
// nor diagnostic strings from the appliance may reach an MCP response.
export function savedScript91(binding,mac){
 validate(binding);
 check(typeof mac==='string'&&/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac));
 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 return probe+`
set -eo pipefail
exec 2>/dev/null
saved(){
 local file
 [ "$(cat /sys/class/net/eth0/address)" = '${mac}' ]
 [ "$(tmsh -q list sys provision level </dev/null | awk '$1=="sys"{m=$3} $1=="level" && $2!="none"{print m, $2}' | sort | paste -sd, -)" = '${binding.modules.split(',').map(m=>m+' nominal').join(',')}' ]
 [ "$(snapshot </dev/null)" = '${binding.snapshot}' ]
 for file in /config/bigip.conf /config/bigip_base.conf; do
  [ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 72
  stat -c '%d:%i:%s:%y:%z' "$file"
  digest < "$file"
 done
}
start=$(set -e; saved)
# Avoid full configuration verification. F5 ID1352445 leaves the appliance
# reporting config-load-in-progress even when the command succeeds.
end=$(set -e; saved)
[ "$start" = "$end" ] || exit 75
printf '%s\\n' "$end" | awk 'NR%2==0'
echo UNCHANGED
`;
}
export function savedResult91(output,expected){
 check(typeof output==='string');
 const match=/^([0-9a-f]{64})\n([0-9a-f]{64})\nUNCHANGED\n$/.exec(output);
 check(match&&match[0]===output&&Array.isArray(expected)&&expected.length===2&&
  expected.every(v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)));
 const files=[match[1]===expected[0],match[2]===expected[1]];
 return {files,matched:files.every(Boolean)};
}
export function verifySaved91(args,binding,mac,expected){
 return savedResult91(runBound(args,binding,savedScript91(binding,mac)),expected);
}

// Some default iRules and monitors contain multiline values. When the full
// listing cannot be parsed, request only the partition column. A failed
// field query must never be interpreted as a hidden module.
export function partitionProbe(){
 return String.raw`partition_only(){
 local marker
 if marker=$(tmsh -q -c "list $1 partition" </dev/null 2>&1 | awk -v family="$1" '
  /^[[:space:]]*$/ {next}
  {
    if(!open){
      if(index($0,family " ")!=1){bad=1;next}
      name=substr($0,length(family)+2)
      if(name!~/^([-a-zA-Z0-9_.:%~\/]+|"[-a-zA-Z0-9_.:%~\/ ]+")[[:space:]]+[{][[:space:]]*$/){bad=1;next}
      open=1;field=0;next
    }
    if(/^[[:space:]]*[}][[:space:]]*$/){
      if(field!=1)bad=1
      n++;open=0;next
    }
    if(!/^[[:space:]]+partition[[:space:]]+[-a-zA-Z0-9_.]+[[:space:]]*$/)bad=1
    field++
  }
  END {if(!open && !bad && n>0)print "READABLE"}
 ');then
  if [ "$marker" = READABLE ];then echo READABLE;return;fi
 fi
 echo UNKNOWN
}
tcp_fields(){
 local marker
 if marker=$(tmsh -q -c 'list ltm monitor tcp /Common/tcp interval timeout' </dev/null 2>&1 | awk '
   NR==1 && /^ltm monitor tcp (\/Common\/)?tcp [{][[:space:]]*$/ {header=1;next}
   header && !end && /^[[:space:]]+adaptive[[:space:]]+disabled[[:space:]]*$/ {adaptive++;next}
   header && !end && /^[[:space:]]+interval[[:space:]]+[0-9]+[[:space:]]*$/ {interval++;next}
   header && !end && /^[[:space:]]+timeout[[:space:]]+[0-9]+[[:space:]]*$/ {seconds++;next}
   NR==4+adaptive && /^[}][[:space:]]*$/ {end=1;next}
   {bad=1}
   END{if(!bad && header && end && adaptive<=1 && interval==1 && seconds==1) print "READABLE"}
 ');then
  if [ "$marker" = READABLE ];then echo READABLE;return;fi
 fi
 echo UNKNOWN
}
review_namespace(){
 local marker
 marker=$(namespace "$1")
 case "$1:$marker" in
  "ltm monitor tcp:UNKNOWN") tcp_fields;;
  "ltm rule:UNKNOWN"|"security log profile:UNKNOWN") partition_only "$1";;
  *) echo "$marker";;
 esac
}`;
}

// Read only. The device never returns a directory path, volume name,
// inventory identifier, or saved configuration line to the controller.
export function diskListingScript(){
 return `set -eo pipefail
tmsh -q list sys disk logical-disk all-properties </dev/null | awk '
 $1=="size"||$1=="vg-free"||$1=="vg-in-use"||$1=="vg-reserved"{
  if(++seen[$1]!=1||$2!~/^[0-9]+$/)exit 1
  value[$1]=$2
 }
 END{
  if(length(seen)!=4)exit 1
  print value["size"],value["vg-free"],value["vg-in-use"],value["vg-reserved"]
 }'
tmsh -q show sys disk directory </dev/null | awk '
 $1=="/config"&&$2~/^[0-9]+$/ {count++; print $2}
 END{if(count!=1)exit 1}'
blockdev --getsize64 /dev/vda </dev/null
`;
}
export function checkDiskFields(d){
 check(exactFields(d,['sizeMiB','freeMiB','usedMiB','reservedMiB','configKiB','bytes'])&&
  Object.values(d).every(n=>Number.isSafeInteger(n)&&n>=0)&&
  d.sizeMiB>0&&d.sizeMiB*1048576===d.bytes&&d.configKiB>0&&
  d.configKiB<=d.usedMiB*1024&&d.usedMiB+d.freeMiB<=d.sizeMiB&&d.reservedMiB<=d.sizeMiB);
 return d;
}
export function parseDisk(output){
 check(typeof output==='string'&&/^\d+ \d+ \d+ \d+\n\d+\n\d+\n$/.test(output));
 const [sizeMiB,freeMiB,usedMiB,reservedMiB,configKiB,bytes]=output.trim().split(/\s/).map(Number);
 return checkDiskFields({sizeMiB,freeMiB,usedMiB,reservedMiB,configKiB,bytes});
}
export function diskListing(args,binding){
 validate(binding);
 return parseDisk(runBound(args,binding,diskListingScript()));
}
