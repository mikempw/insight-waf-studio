# Appended to the read-only appliance probe. Never query configuration values.
before=$(snapshot) || exit 71
[[ "$before" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 72
clean() { sed -r 's/\x1B\[[0-9;]*[mK]//g'; }
topics=$(tmsh -q help | clean | awk '
 /^Modules:/ {start=1;next}
 !start {next}
 /\017/ {sub(/\017.*/,""); sub(/^ +/,""); group=$0;next}
 NF && group {for(i=1;i<=NF;i++) print group " " $i}
') || exit 73
while IFS= read -r topic;do
 [[ "$topic" =~ ^[a-zA-Z0-9_-]+( [a-zA-Z0-9_-]+)+$ ]] || exit 74
 printf '@@%s\n' "$topic"
 # Restrict discovery to built-in help. Missing manuals remain visible.
 read -ra words <<<"$topic"
 tmsh -q help "${words[@]}" 2>/dev/null | clean | awk '
 /^   (CREATE|MODIFY)/ {scan=1;next}
 scan && /^ +options: *$/ {options=1;next}
 options && NF {
   match($0,/^ */)
   if(!indent)indent=RLENGTH
   if(RLENGTH<indent)exit
   if(RLENGTH==indent && $1!="all" && $1!="}")print substr($0,indent+1)
 }' || true
done <<<"$topics"
after=$(snapshot) || exit 75
[[ "$before" == "$after" ]] || exit 76
echo UNCHANGED
