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
