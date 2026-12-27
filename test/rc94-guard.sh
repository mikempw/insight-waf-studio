# Restricted to the two fixed priority commands. This lock only coordinates
# Studio. A management reservation remains necessary for other writers.
umask 077
lock=/var/run/insight-studio-priority94
check_lock(){
 [[ -d "$lock" && ! -L "$lock" && "$lock" -ef /proc/$$/fd/8 ]] &&
 [[ "$(stat -c %u:%a "$lock")" = "0:700" ]] &&
 [[ "$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64)" = "$boot" ]] || return 1
 # Confirm a different open description cannot acquire the lock.
 if flock -n "$lock" true; then return 1; else [[ $? = 1 ]]; fi
}
mkdir -m700 "$lock" || exit 77
exec 8< "$lock" || exit 77
release_lock(){
 [[ "$lock" -ef /proc/$$/fd/8 ]] && rmdir "$lock" || exit 77
}
trap release_lock EXIT
flock -n 8 && check_lock || exit 77
commit_current(){
 local expected="$1" result
 [[ ( "$1" = "$old" && "$2" = "$change" ) || ( "$1" = "$new" && "$2" = "$undo" ) ]] || return 1
 result=$(commit_priority "$2") && [[ "$result" = CLEAN ]]
}
guard_submission(){
 local ready field
 check_lock && tmsh -q show sys failover |grep -q 'Failover active' || return 1
 ready=$(tmsh -q show sys ready) || return 1
 for field in config license provision;do
  grep -Eq "^[[:space:]]*$field[[:space:]]+yes[[:space:]]*$" <<< "$ready" || return 1
 done
 same "$expected"
}
