# Additional diagnosis for RC.88 validation-only trials. Keep the actual,
# unfiltered snapshot for every before/after comparison. Never normalize a
# different digest, a different update, or a change to update configuration.
if [[ "$levels" == apm,ltm && "$(printf '%s\n' "$current" | awk '{print $5}' | digest)" == 14197ccbc8c7694053ef96916f21655d9446fe9234e1ddc3198de2fdd5a99ec0 ]]; then
  observed=$(tmsh -q -c 'cd /; list recursive' | awk '
    /^sys software update-status / {inside=1;count++}
    inside {print}
    /^}$/ {inside=0}
    END {if (count!=5 || inside) exit 1}
  ' | digest) || exit 91
  [[ "$observed" == 2a3940ddb38cf5df54f6d8dbc80833857ab8b9cf033b56486017f8e0bb4a52df ]] || exit 92
  candidate=$(tmsh -q -c 'cd /; list recursive' | awk '
    /^sys software update-status / {inside=1;count++}
    !inside {print}
    /^}$/ {inside=0}
    END {if (count!=5 || inside) exit 1}
  ' | digest) || exit 93
  [[ "$(snapshot)" == "$current" ]] || exit 94
fi

# Only observed raw states of the ASM profile can trigger this comparison.
# Reproduce the archived full listing after excluding exactly two telemetry
# lines. Retain the original raw fingerprint for every stability check.
expected_errors=
if [[ "$levels" == asm,ltm ]]; then
  case "$(printf '%s\n' "$current" | awk '{print $5}' | digest)" in
    762ab61f0e6dd8211f6741abe5b1962c4ae9012cd64dbfd4e5597f7dd184c88d) expected_errors=2 ;;
    e0d8d2ace0c3a11e63323a17e8b15e037081339579382899551dddfe03e6d49e) expected_errors=3 ;;
    5e41a2fdf9d2c35bd2c4811a96ae704e3c12c508c92f16a5f01bcc3d9f3e3a26) expected_errors=4 ;;
  esac
fi
if [[ -n "$expected_errors" ]]; then
  candidate=$(tmsh -q -c 'cd /; list recursive' | awk -v expected="$expected_errors" '
    /^sys software update \{$/ {block++; inside=1}
    inside && /^    check-status failure$/ {status++; next}
    inside && $0 == ("    errors " expected) {errors++; next}
    /^}$/ {inside=0}
    {print}
    END {if(block!=1 || inside || status!=1 || errors!=1)exit 1}
  ' | digest) || exit 95
  [[ "$(snapshot)" == "$current" ]] || exit 96
fi
