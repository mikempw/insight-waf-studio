# Read only. Do not expose the running configuration on the control channel.
set -euo pipefail
unset LC_ALL
mac=$(cat /sys/class/net/eth0/address)
if [[ "$1" == runtime ]]; then
  services=$(tmsh -q -c 'cd /; show ltm virtual recursive; show ltm pool recursive; show ltm node recursive')
  [ -z "$services" ]
  echo "EMPTY $mac"
  exit
fi
[ "$1" = configured ]
current=$(snapshot)
[[ "$current" = '17.5.1.6 0.0.25 nominal Standalone '* ]]
tmsh -q show sys ready | awk '$2=="yes"{n[$1]++}END{exit !(n["config"]==1&&n["license"]==1&&n["provision"]==1)}'
tmsh -q show sys mcp-state | awk '/Running Phase/&&$NF=="running"{p++}/Last Configuration Load Status/&&$NF=="full-config-load-succeed"{s++}END{exit !(p==1&&s==1)}'
tmsh -q show sys failover | grep -q '^Failover active'
objects=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive')
[ -z "$objects" ]
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3}$1=="level"&&$2!="none"{print m}' | sort | paste -sd,)
tmsh -q -c 'cd /; list recursive' | awk '/qa_|qa_tenant|ASM_qa_|rc45_/{n++}END{exit n!=0}'
[ "$(snapshot)" = "$current" ]
echo "$mac $levels $current"
