# Fixed, read-only standalone lab preflight. Emit counts only.
set -e
before=$(snapshot)
[[ "$before" == '17.5.1.6 0.0.25 '* ]] || exit 72
inspect_path() {
  # Only compare exhaustion state. Free block counts can vary during a read.
  df -Pk /config | awk '
    $6=="/config" && $4~/^[0-9]+$/ {n++; print "config-space",($4>0?1:0)}
    END{if(n!=1)exit 1}' || return 1
  tmsh -q show net interface 2>/dev/null | awk '
    $1~/^[0-9]+[.][0-9]+$/ {
      if(seen[$1]++ || $2 !~ /^(up|down|uninit|disabled)$/)exit 1
      n++; if($2=="up")active++
    }
    END{if(!n)exit 1; print "links",n,active+0}' || return 1
  for kind in 'net vlan' 'net self' 'ltm virtual' 'ltm pool' 'ltm node' 'cm device' 'cm device-group'; do
    tmsh -q -c "cd /; list $kind recursive one-line" 2>/dev/null | awk -v k="$kind" '
      NF && index($0,k " ")!=1{exit 1}
      NF && (k!="cm device-group" || / type sync-failover /){n++}
      END{print k,n+0}' || return 1
  done
}
first=$(inspect_path) || exit 73
second=$(inspect_path) || exit 74
after=$(snapshot)
[[ "$first" == "$second" && "$before" == "$after" ]] || exit 75
printf '%s\nUNCHANGED\n' "$first"
