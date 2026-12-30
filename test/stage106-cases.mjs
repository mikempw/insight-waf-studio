// Fixed validation-only controls. Each proposed change has one delete.
// No dynamic arguments, rule bodies, credentials or TMSH help output.
import {iruleVectors} from './irule106-diagnostics.mjs';
import {hash} from '../lib/live-verify.mjs';
const one=(id,kind,object,fields)=>[id,'create '+kind+' /Common/'+object+' '+fields,'delete '+kind+' /Common/'+object];
const rows=[
 ...iruleVectors(),
 one('lsn-members','ltm lsn-pool','qa_lsn','members add { 192.0.2.0/28 }'),
 one('lsn','ltm lsn-pool','qa_lsn','mode napt members add { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100'),
 one('fps','security anti-fraud profile','qa_fraud','description qa'),
 one('pem','pem policy','qa_subscriber','status enabled rules add { qa_gate { precedence 10 gate-status enabled } }'),
 one('bot-strict','security bot-defense profile','qa_bot','api-access-strict-mitigation disabled'),
 one('access-ldap','apm aaa ldap','qa_directory','use-pool disabled server 192.0.2.17'),
 one('per-request','apm policy access-policy','qa_request','type per-request'),
 one('per-request-policy','apm policy access-policy','qa_request','type per-request-policy'),
 one('url-filter','apm url-filter','qa_filter','description qa'),
 one('template','sys application template','qa_template','description qa')
];
export const stageScope=()=>hash(JSON.stringify(['stage-controls',rows]));
export const stageVectors=()=>structuredClone(rows);

// Only the fixed batch response classes leave the guest. The PTY exits
// immediately on an unexpected response. Never submit a partial batch.
import {protocolScript} from './rc91-protocol-trial.mjs';
export function stageDiagnostics(probe){
 // The protocol variant explicitly discards even an empty batch after
 // TMSH reports a syntax error. Preserve its exact batch prompt checks.
 const script=protocolScript();
 const body=script.slice(script.indexOf('interactive_check()'),script.indexOf('# This diagnostic'));
 if(hash(body)!=='41b42f2cc01add044bc71752d1bee6574b3efd61faf31134fbd7ac03bd8c0a7f')throw Error('PROBE_CHANGED');
 const classified=body.replace('local staged=0','local staged=0 failure=')
  .replace('send_line "$cmd" && read_prompt && [[ "$prompt" = *"[batch mode]$normal" ]] || exit 1',`send_line "$cmd" || { echo STAGE_ECHO; exit 1; }
      read_prompt || { echo STAGE_READ; exit 1; }
      [[ "$prompt" = *"[batch mode]$normal" ]] || { echo STAGE_PROMPT; exit 1; }`)
  .replace('        decision=INCONCLUSIVE\n        break',`        case "$prompt" in
          *[Ss]yntax*[Uu]nexpected*) failure=STAGE_SYNTAX_UNEXPECTED ;;
          *[Ss]yntax*[Ii]nvalid*) failure=STAGE_SYNTAX_INVALID ;;
          *[Ss]yntax*) failure=STAGE_SYNTAX ;;
          *[Aa]mbiguous*) failure=STAGE_AMBIGUOUS ;;
          *[Ee]rror*) failure=STAGE_ERROR ;;
          *) failure=STAGE_OTHER ;;
        esac
        decision=INCONCLUSIVE
        break`)
  // Preserve the narrow success and single-rejection rules. For an
  // unclassified validate-only response return only a closed category.
  .replace("    fi\n    fi\n    send_line 'delete cli transaction'",`      if [[ "$decision" = INCONCLUSIVE ]]; then
      case "$response" in
        *[Ww][Aa][Rr][Nn][Ii][Nn][Gg]*) failure=SUBMIT_WARNING ;;
        *[Nn]ot\\ provisioned*|*[Nn]ot\\ licensed*) failure=SUBMIT_UNAVAILABLE ;;
        *[Ss]yntax*) failure=SUBMIT_SYNTAX ;;
        *[Nn]ot\\ supported*|*[Uu]nsupported*) failure=SUBMIT_UNSUPPORTED ;;
        *[Ss]cript*|*[Tt][Cc][Ll]*) failure=SUBMIT_SCRIPT ;;
        *[Ee]rror*) failure=SUBMIT_ERROR ;;
        *[Ff]ail*) failure=SUBMIT_FAILURE ;;
        *[![:space:]]*) failure=SUBMIT_OTHER ;;
        *) failure=SUBMIT_WHITESPACE ;;
      esac
      fi
    fi
    fi
    send_line 'delete cli transaction'`)
  .replace('  echo "$decision"','  echo "${failure:-$decision}"');
 if(!classified.includes('failure=SUBMIT_OTHER')||!classified.includes('failure=STAGE_OTHER')||!classified.includes('echo STAGE_READ'))throw Error('CLASSIFICATION');
 return probe.slice(0,probe.indexOf('interactive_check()'))+classified+probe.slice(probe.indexOf('# This diagnostic'));
}
