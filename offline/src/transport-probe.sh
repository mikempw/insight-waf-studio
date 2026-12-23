# This diagnostic never accepts candidate text. Only the batch-capable path
# can proceed to the existing noninteractive transaction adapter.
first=$(snapshot) || exit 70
[ -w /var/tmp ] && [ -x /var/tmp ] || exit 71
mode=UNCONFIRMED
if reply=$(unset LC_ALL; tmsh -q -c 'create cli transaction; delete cli transaction' 2>&1); then
  [ -z "$reply" ] && mode=BATCH
elif [ "$reply" = 'Batch mode transactions are only available in interactive mode' ]; then
  mode=INTERACTIVE_ONLY
  if [[ "$first" == "17.5.1.6 0.0.25 "* ]] && declare -F interactive_check >/dev/null; then
    diagnostic=$(interactive_check)
    if [[ "$diagnostic" == CLEAN ]]; then mode=PTY; fi
  fi
fi
second=$(snapshot) || exit 73
[ "$first" = "$second" ] || exit 74
case "$mode" in
  PTY) printf 'PTY %s\n' "$second";;
  BATCH) printf '%s\n' "$second";;
  *) printf '%s\n' "$mode";;
esac
