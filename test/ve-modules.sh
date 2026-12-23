# Fixed read-only queries. Object values, names and license text stay on the VE.
before=$(snapshot) || exit 70
[[ "$before" == "17.5.1.6 0.0.25 "* ]] || exit 71
unset LC_ALL
tmsh -q list sys provision level 2>/dev/null | awk '
  $1=="sys" && $2=="provision" && $3~/^[a-z0-9-]+$/ {module=$3}
  $1=="level" && module && $2~/^(none|minimum|nominal|dedicated)$/ {print "level",module,$2; module=""}
' || exit 72
tmsh -q show sys license 2>/dev/null | awk '
  /Active Modules/ {active=1; next}
  active && /^[[:space:]]*(Optional|Inactive|Available) Modules/ {active=0}
  active {
    for(i=1;i<=NF;i++) {
      key=tolower($i); gsub(/[^a-z0-9-]/,"",key)
      if(key~/^(ltm|asm|apm|gtm|afm|dns|sslo|pem|cgnat|avr|ilx|lc|swg|urldb|fps|vcmp|dos|waf)$/ && !seen[key]++)print "hint",key
    }
  }
' || exit 73
tmsh -q show sys provision 2>/dev/null | awk '
  tolower($1)~/^(ltm|asm|apm|gtm|afm|sslo|pem|cgnat|avr|ilx|lc|swg|urldb|fps|vcmp|dos)$/ {
    if(NF==5 && $2~/^[0-9]+$/)print "allocation",tolower($1),($2+$3+$4+$5>0?"present":"zero")
  }
' || exit 73
if tmsh -q show sys hardware | grep -E '^[[:space:]]*Name[[:space:]]+BIG-IP Virtual Edition[[:space:]]*$' >/dev/null; then
  missing=$(tmsh -q list sys provision vcmp 2>&1)
  if [[ $? == 1 && "$missing" == "01020036:3: The requested module allocation (vcmp) was not found." ]]; then
    echo "platform vcmp VE_NO_ALLOCATION"
  fi
fi
check_read() {
  local key=$1 kind=$2 status option=one-line
  case "$key" in irules) option=;; security) option=partition;; esac
  status=$(tmsh -q -c "list $kind $option" 2>&1 | awk -v kind="$kind" '
    index($0,kind " ")==1 && /\{/ {rows++; next}
    /^\[api-status-warning\]/ {warning=1; next}
    rows && kind=="ltm rule" {next}
    rows && (/^[[:space:]]/ || /^}/) {next}
    /^Syntax Error: "[a-z-]+" unexpected argument$/ {token=$3; gsub(/"/,"",token); next}
    /[Ss]yntax [Ee]rror/ {syntax=1; next}
    /[Nn]ot [Pp]rovisioned|[Nn]ot [Ll]icensed/ {availability=1; next}
    NF {unexpected=1}
    END {if(token && NR==1)print "TOKEN_"token; else print token || syntax?"SYNTAX":availability?"UNAVAILABLE":unexpected?"UNEXPECTED":warning?"WARNING":rows?"OBJECTS":"EMPTY"}
  ')
  if [ $? != 0 ] && [[ "$status" != SYNTAX && "$status" != UNAVAILABLE && "$status" != TOKEN_* ]]; then status=ERROR; fi
  printf 'read %s %s\n' "$key" "$status"
}
check_read ltm 'ltm pool'
check_read asm 'asm policy'
check_read apm 'apm profile access'
check_read gtm 'gtm wideip a'
check_read afm 'security firewall policy'
check_read net 'net vlan'
check_read sys 'sys ntp'
check_read cm 'cm device-group'
check_read auth 'auth source'
check_read sslo 'sys provision sslo'
check_read pem 'pem policy'
check_read cgnat 'ltm lsn-pool'
check_read avr 'ltm profile analytics'
check_read ssl 'ltm profile client-ssl'
check_read irules 'ltm rule'
check_read ilx 'ilx workspace'
check_read lc 'gtm link'
check_read swg 'apm url-filter'
check_read urldb 'sys url-db'
check_read fps 'security anti-fraud profile'
check_read vcmp 'vcmp guest'
check_read security 'security log profile'
check_read analytics 'analytics global-settings'
check_read ltm-dns 'ltm profile dns'
check_read sys-file 'sys file ssl-cert'
check_read app 'sys application service'
check_read dos 'security dos profile'
after=$(snapshot) || exit 74
[ "$before" = "$after" ] || exit 75
echo UNCHANGED
