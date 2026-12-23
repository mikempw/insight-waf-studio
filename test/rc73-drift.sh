# Called after rc58-baseline.sh in configured mode. No export crosses SSH.
# Only the precise RC.72 pair of status lines is eligible for diagnosis.
candidate=$(tmsh -q -c 'cd /; list recursive' | awk '
  /^sys software update \{$/ {block++; inside=1}
  inside && /^    check-status failure$/ {status++; next}
  inside && /^    errors 1$/ {errors++; next}
  /^}$/ {inside=0}
  {print}
  END {if(block!=1 || inside || status!=errors || status>1) exit 1}
' | digest) || candidate=UNCLASSIFIED
[ "$(snapshot)" = "$current" ]
# Report only whether both sources agree on resolver presence.
configured=$(tmsh -q list sys dns name-servers | awk '
  $1=="name-servers" {seen++; if($2=="none") print "NONE"; else if($2=="{") print "PRESENT"; else exit 1}
  END{if(seen!=1)exit 1}')
effective=$(awk '$1=="nameserver" && NF>=2 {n++} END{print (n?"PRESENT":"NONE")}' /etc/resolv.conf)
[ "$configured" = "$effective" ] || configured=INCONSISTENT
echo "$candidate $configured"
