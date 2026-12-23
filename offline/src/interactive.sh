# Run inside the pinned lab shell. The caller supplies only locally allowlisted
# lines. No proposal bytes enter the PTY before the exact batch prompt.
interactive_check() (
  # On 17.5.1.6, staging an ILX workspace can persist it even after discard.
  local candidate
  for candidate in "$@"; do
    if [[ "$candidate" =~ ^[[:space:]]*(tmsh[[:space:]]+)?(create|modify|delete)[[:space:]]+/?ilx([[:space:]/]|$) ]]; then
      echo STAGE
      exit 1
    fi
  done
  unset LC_ALL
  export TERM=dumb
  coproc LAB { /bin/script -q -c 'stty cols 2048; tmsh -q' /dev/null 2>&1; }
  local reader=${LAB[0]} writer=${LAB[1]} child=$LAB_PID prompt tail line normal cmd
  trap 'exec {writer}>&-; kill "$child" 2>/dev/null || :; wait "$child" 2>/dev/null || :' EXIT
  read_prompt() {
    prompt=''
    while (( ${#prompt} < 512 )); do
      IFS= read -r -u "$reader" -t 4 -N 1 tail || return 1
      if [[ "$tail" == '#' ]]; then
        IFS= read -r -u "$reader" -t 2 -N 1 tail && [[ "$tail" = ' ' ]]
        return
      fi
      prompt+=$tail
    done
    return 1
  }
  send_line() {
    # Allow interactive line editing to resume after each prompt.
    sleep 0.1 || return 1
    printf '%s\n' "$1" >&"$writer" &&
      IFS= read -r -u "$reader" -t 8 -n 2048 line &&
      [[ "${line%$'\r'}" = "$1" ]]
  }
  read_prompt && [[ "$prompt" =~ ^[a-zA-Z0-9_.-]+@\([a-zA-Z0-9_.-]+\)\(cfg-sync\ Standalone\)\(Active\)\(/Common\)\(tmos\)$ ]] || { echo INITIAL_PROMPT; exit 1; }
  normal=$prompt
  send_line 'create cli transaction' && read_prompt && [[ "$prompt" = "[batch mode]$normal" ]] || { echo NO_BATCH; exit 1; }
  if (( $# == 0 )); then
    send_line 'delete cli transaction' || { echo DISCARD; exit 1; }
  else
    for cmd in "$@"; do
      send_line "$cmd" && read_prompt && [[ "$prompt" = $'Command added to the current transaction\r\n'"[batch mode]$normal" ]] || { echo STAGE; exit 1; }
    done
    send_line 'submit cli transaction validate-only' && read_prompt &&
      [[ "$prompt" = "[batch mode]$normal" ]] || { echo SUBMIT; exit 1; }
    send_line 'delete cli transaction' || { echo DISCARD; exit 1; }
  fi
  if (( $# > 0 )); then
    local question='Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
    # The PTY may still be switching from line editing to single-key
    # confirmation when the question arrives. Keep the exact echo checks.
    IFS= read -r -u "$reader" -t 5 -N "${#question}" tail &&
      [[ "$tail" = "$question" ]] && sleep 0.1 && printf y >&"$writer" &&
      IFS= read -r -u "$reader" -t 4 -n 3 line && [[ "$line" = $'y\r' ]] || { echo DISCARD; exit 1; }
  fi
  read_prompt && [[ "$prompt" = "$normal" ]] || { echo RESULT; exit 1; }
  send_line quit || { echo QUIT; exit 1; }
  if IFS= read -r -u "$reader" -t 5 -N 1 tail || [[ $? != 1 ]]; then echo TRAILING; exit 1; fi
  wait "$child" || { echo EXIT; exit 1; }
  trap - EXIT
  echo CLEAN
)
