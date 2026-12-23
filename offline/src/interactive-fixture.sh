# Test-only PTY stand-in, invoked by the offline Rust regression suite.
normal='lab@(fixture)(cfg-sync Standalone)(Active)(/Common)(tmos)# '
batch="[batch mode]$normal"
printf '%s' "$normal"
while IFS= read -r line; do
  printf '%s\n' "$line" >> commands
  printf '%s\r\n' "$line"
  case "$line" in
    'create cli transaction')
      if [ "$RESULT" = 'no-batch' ]; then printf '%s' "$normal"; else printf '%s' "$batch"; fi;;
    'create ltm node '*|'create ltm pool '*)
      [ "$RESULT" = 'partial' ] && printf 'error\r\n'
      printf 'Command added to the current transaction\r\n%s' "$batch";;
    'submit cli transaction validate-only')
      [ "$RESULT" = 'invalid' ] && printf '01070000:3: rejected\r\n'
      printf '%s' "$batch";;
    'delete cli transaction')
      if [ "$RESULT" = 'wrong-confirmation' ]; then
        printf 'Unexpected question with the same length as the previous question? (y/n) '
      else
        printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
      fi
      IFS= read -r -N 1 answer || exit 1
      [[ "$answer" = y ]] || exit 1
      printf 'y\r\n%s' "$normal";;
    quit)
      [ "$RESULT" = trailing ] && echo 'unexpected'
      exit 0;;
    *) exit 1;;
  esac
done
