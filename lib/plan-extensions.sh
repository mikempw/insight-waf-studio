# Fixed namespace reads. Emit only names for dependencies, never key or
# certificate bodies. The full snapshot independently protects other fields.
extended_inventory(){
 if [[ -n ${paired_kind:-} ]];then paired_inventory;return $?;fi
 local obj=${extension_name#/}
 tmsh -q list sys provision level || return 1
 case "$extension_kind" in
  'gtm datacenter'|'gtm pool a'|'gtm wideip a') gtm_inventory "$extension_kind" "$extension_name" ;;
  'security firewall address-list'|'security firewall rule-list'|'security firewall policy') afm_inventory "$extension_kind" "$extension_name" ;;
  'ltm profile analytics'|'security log profile') profiles_inventory "$extension_kind" "$extension_name" ;;
  'ltm lsn-pool'|'pem policy'|'security anti-fraud profile') carrier_inventory "$extension_kind" "$extension_name" ;;
  'apm url-filter'|'security bot-defense profile') protection_inventory "$extension_kind" "$extension_name" ;;
  'sys dns'|'sys url-db download-schedule urldb') settings_inventory "$extension_kind" "$extension_name" ;;
  'auth partition'|'cm device-group'|'cm traffic-group') empty_inventory "$extension_kind" "$extension_name" ;;
  'sys ntp') tmsh -q list sys ntp servers ;;
  'sys syslog') tmsh -q list sys syslog remote-servers ;;
  'ltm profile dns')
   tmsh -q -c 'cd /; list ltm profile dns recursive defaults-from' | project_names "$obj" ;;
  'ltm profile client-ssl')
   tmsh -q -c 'cd /; list sys file ssl-cert recursive one-line; list sys file ssl-key recursive one-line' |
    awk '$1=="sys" && $2=="file" && (($3=="ssl-cert" && ($4=="Common/default.crt" || $4=="Common/ca-bundle.crt")) ||
     ($3=="ssl-key" && $4=="Common/default.key")) {print $1,$2,$3,$4,"{ }"}' || return 1
   tmsh -q -c 'cd /; list ltm profile client-ssl recursive defaults-from cert key chain' | project_names "$obj" ;;
  'sys url-db url-category')
   tmsh -q -c 'cd /; list sys url-db url-category recursive display-name' | project_names "$obj" ;;
  *) return 1 ;;
 esac
}
project_names(){
 awk -v kind="$extension_kind" -v name="$1" '
 /^[^[:space:]}]/ {
  if ($1" "$2" "$3!=kind || $5!="{") exit 1
  current=($4==name)
  if (!current) print $1,$2,$3,$4,"{ }"
 }
 current {print}
 /^}/ {current=0}'
}
