import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
const hash=data=>createHash('sha256').update(data).digest('hex');
const check=ok=>{if(!ok)throw Error('VALIDATION_PROBE')};
const probePin='8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc';
// Retain the pinned PTY and echo checks. A validation error must return
// to batch mode and complete the same explicit discard as a success.
export function validatedProbe(){
 const source=['probe.sh','interactive.sh','transport-probe.sh'].map(file=>
  readFileSync(new URL('../offline/src/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 check(hash(source)===probePin);
 const old=`    send_line 'submit cli transaction validate-only' && read_prompt &&
      [[ "$prompt" = "[batch mode]$normal" ]] || { echo SUBMIT; exit 1; }`;
 check(source.split(old).length===2&&source.split('  echo CLEAN').length===2);
 return source.replace(old,`    send_line 'submit cli transaction validate-only' && read_prompt || exit 1
    [[ "$prompt" = *"[batch mode]$normal" ]] || exit 1
    if [[ "$prompt" != "[batch mode]$normal" ]]; then
      decision=INCONCLUSIVE
      # TMOS may prepend a transaction failure banner. Accept only one
      # standalone severity-3 MCPD code, never a warning or mixed response.
      local response=\${prompt%"[batch mode]$normal"}
      if [[ "$response" =~ (^|[[:space:]:])(01[0-9a-fA-F]{6}:3):[[:space:]]*[^[:space:]] ]]; then
        local number=\${BASH_REMATCH[2]} other=\${response/"\${BASH_REMATCH[2]}:"/}
        if ! [[ "$response" =~ [Ww][Aa][Rr][Nn][Ii][Nn][Gg]: || "$other" =~ [[:xdigit:]]{8}:[0-9]{1,2}: ]]; then
          decision="REJECTED $number"
        fi
      fi
    fi`).replace('  local candidate','  local candidate decision=CLEAN')
   .replace('  echo CLEAN','  echo "$decision"');
}
