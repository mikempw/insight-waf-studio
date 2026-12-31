# Invoked only for the two pinned declarations on disposable disk copies.
# "create" is the digest of the declaration. Never use the inline command.
inverse=("$remove")
merge_fixed() (
 local file message
 umask 077
 file=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 1
 trap 'rm -f -- "$file"' EXIT
 printf %s "$payload" | base64 -d > "$file" || exit 1
 exact_file(){
  [[ -f "$file" && ! -L "$file" && "$(digest < "$file")" = "$create" ]]
 }
 exact_file && baseline || exit 1
 message=$(tmsh -q load sys config verify merge file "$file" 2>&1) &&
  [[ $message =~ ^[[:space:]]*Validating[[:space:]]configuration[.][.][.][[:space:]]+"$file"[[:space:]]*$ ]] || exit 1
 phase=CREATE
 exact_file && guard_submission "$create" && exact_file || exit 1
 message=$(tmsh -q load sys config merge file "$file" 2>&1) || exit 1
 [[ $message != *Warning* && $message != *Error* && $message != *failed* ]] || exit 1
 rm -f -- "$file" && [[ ! -e "$file" ]] || exit 1
 trap - EXIT
)
merge_fixed || exit 86
