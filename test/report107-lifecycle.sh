# Six separately guarded operations. All fixture content is constant.
# An uncertain submit, drift or missed observation requires discarding the
# isolated disk. No blind retry, guessed inverse, save or report execution.
exec 4>&1
read -r _ _ _ _ initial ltm_base network_base <<< "$first"
[[ "$initial" = "$running" && "$ltm_base" =~ ^[a-f0-9]{64}$ && "$network_base" =~ ^[a-f0-9]{64}$ ]] || exit 100
# Keep the bounded trial well away from the next hourly scheduler boundary.
window(){
 local now minute
 now=$(date +%Y%m%d%H%M) && [[ $now =~ ^[0-9]{12}$ && ${now:0:10} = "$hour" ]] || return 1
 minute=${now:10:2}
 (( 10#$minute < 45 ))
}
hour=$(date +%Y%m%d%H) && [[ $hour =~ ^[0-9]{10}$ ]] || exit 101
minute=$(date +%M) && [[ "$minute" =~ ^[0-9]{2}$ ]] && (( 10#$minute < 30 )) || exit 102
state(){
 local actual previous_report=$running previous_mail=$running gtm_now
 unchanged && window && report_closed && gtm_now=$(gtm_bytes) && [[ "$gtm_now" = "$original_gtm" ]] &&
  tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
  tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' || return 1
 read -r _ _ _ _ actual _ <<< "$expected"
 [[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone $actual $ltm_base $network_base" ]] || return 1
 case "$1" in
  EMPTY) [[ "$expected" = "$first" ]] && clean_report || return 1 ;;
  MAIL) [[ "$expected" = "$mail_state" ]] || return 1; previous_mail=$mail_id ;;
  REPORT) [[ "$expected" = "$report_state" ]] || return 1; previous_mail=$mail_id; previous_report=$report_id ;;
  CHANGED) [[ "$expected" = "$changed_state" ]] || return 1; previous_mail=$mail_id; previous_report=$report_id ;;
  *) return 1 ;;
 esac
 report_inventory "$1" "$running" "$actual" "$previous_mail" "$previous_report"
}
guard_submission(){
 local permit
 [[ $# = 1 && "$1" = "$approved" ]] && state "$before" &&
  printf 'READY %s\n' "$phase" >&4 && IFS= read -r -t 15 -u 3 permit &&
  [[ "$permit" = "SUBMIT $phase" ]] && state "$before"
}
clean(){
 local result
 result=$(interactive_check "$@") && [[ "$result" = CLEAN ]]
}
apply_report(){
 local phase=$1 before approved result
 [[ $# = 1 ]] || return 1
 case "$phase" in
  MAIL) before=EMPTY; approved=$mail ;;
  CREATE) before=MAIL; approved=$create ;;
  CHANGE) before=REPORT; approved=$change ;;
  RESTORE) before=CHANGED; approved=$restore ;;
  DELETE) before=REPORT; approved=$remove ;;
  UNMAIL) before=MAIL; approved=$unmail ;;
  *) return 1 ;;
 esac
 state "$before" && clean "$approved" && state "$before" &&
  result=$(commit_report "$approved") && [[ "$result" = CLEAN ]]
}
state EMPTY && sleep 3 && state EMPTY || exit 103
missing=$(interactive_check "$create") && [[ "$missing" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] || exit 104
state EMPTY && printf 'MISSING %s\n' "$missing" || exit 105
# Discard-only full paths, including the matching inverse, before writes.
clean "$mail" "$create" "$change" && state EMPTY || exit 106
clean "$mail" "$create" "$change" "$restore" "$remove" "$unmail" && state EMPTY || exit 107
apply_report MAIL || exit 108
mail_state=$(snapshot) || exit 109
read -r _ _ _ _ mail_id _ <<< "$mail_state"
[[ "$mail_id" != "$running" ]] || exit 110
expected=$mail_state
state MAIL && clean "$unmail" && state MAIL || exit 111
echo MAIL_VALIDATED
apply_report CREATE || exit 112
report_state=$(snapshot) || exit 113
read -r _ _ _ _ report_id _ <<< "$report_state"
[[ "$report_state" = "$mail_state" && "$report_id" = "$mail_id" ]] && report_id=$(report_digest) && [[ "$report_id" =~ ^[a-f0-9]{64}$ ]] || exit 114
expected=$report_state
state REPORT && clean "$remove" && state REPORT || exit 115
duplicate=$(interactive_check "$create") && [[ "$duplicate" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] && state REPORT || exit 116
printf 'DUPLICATE %s\n' "$duplicate"
echo BASELINE
clean "$change" "$restore" && state REPORT || exit 117
apply_report CHANGE || exit 118
changed_state=$(snapshot) && [[ "$changed_state" = "$report_state" ]] || exit 119
expected=$changed_state
state CHANGED && sleep 3 && state CHANGED || exit 120
echo READBACK
clean "$restore" && state CHANGED || exit 121
echo INVERSE_VALIDATED
apply_report RESTORE || exit 122
expected=$report_state
state REPORT && sleep 3 && state REPORT || exit 123
echo BASELINE_RESTORED
apply_report DELETE || exit 124
expected=$mail_state
state MAIL || exit 125
echo MAIL_RESTORED
apply_report UNMAIL || exit 126
expected=$first
state EMPTY && sleep 15 && state EMPTY || exit 127
echo RESTORED
