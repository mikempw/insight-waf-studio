import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

export function simulatedPty(script){
 assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 const interactive=script.slice(script.indexOf('interactive_check()'),script.indexOf('# This diagnostic'))
   .replace(/coproc LAB \{ [^\n]+/, 'coproc LAB { fake; }');
 assert.doesNotMatch(interactive,/\/bin\/script|tmsh -q/);
 const simulated=`
sleep(){ :; }
fake(){
 local p='user@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' cmd reply
 printf '%s# ' "$p"
 while IFS= read -r cmd; do
  printf '%s\\r\\n' "$cmd"
  case "$cmd" in
   "create cli transaction") printf '[batch mode]%s# ' "$p";;
   "create ltm node sample")
    [[ "$FAULT" != lost ]] || { printf 'error%s# ' "$p"; continue; }
    [[ "$FAULT" != first && "$FAULT" != empty ]] || { printf '%s[batch mode]%s# ' "\${MESSAGE:-unrecognized}" "$p"; continue; }
    printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p";;
   "create ltm pool sample")
    if [[ "$FAULT" = second || "$FAULT" = nocheck ]]; then
     printf '01020036:3: stage only[batch mode]%s# ' "$p"
    else printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p"; fi;;
   "create ltm virtual sample")
    [[ -z "$FAULT" || "$FAULT" = discard ]] || return 1
    printf 'Command added to the current transaction\\r\\n[batch mode]%s# ' "$p";;
   "submit cli transaction validate-only")
    [[ -z "$FAULT" || "$FAULT" = discard ]] || return 1
    printf '%s[batch mode]%s# ' "$MESSAGE" "$p";;
   "delete cli transaction")
    [[ "$FAULT" != discard ]] || return 1
    [[ "$FAULT" != empty && "$FAULT" != nocheck ]] || { printf '%s# ' "$p"; continue; }
    printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
    IFS= read -r -N 1 reply && [[ "$reply" = y ]] || return 1
    printf 'y\\r\\n%s# ' "$p";;
   quit) return 0;;
   *) return 1;;
  esac
 done
}
`+interactive+"\ninteractive_check 'create ltm node sample' 'create ltm pool sample' 'create ltm virtual sample'";
 return simulated;
}
