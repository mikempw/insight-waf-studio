#!/usr/bin/env bash
# Linux administrator regression. Use a private tmpfs, never the host policy.
set -euo pipefail
unshare --mount --propagation private bash -euo pipefail <<'ISOLATED'
mount -t tmpfs -o mode=755,nosuid,nodev,noexec tmpfs /etc
mkdir -m755 /etc/insight-studio
policy=/etc/insight-studio/studio-pair.json
install=(python3 -I -B scripts/rc91-install-studio-policy.py)
candidate=$(printf '{"schema":1,"purpose":"studio-paired-management","uid":123,"gid":456,"enrollment":"%064d","journalInode":"678","drafts":"%064d","pairSize":2,"permissions":["local-check","attended-inspection","encrypted-preservation","independent-disposition"],"deviceWrite":false,"signing":false,"release":false}' 1 2)
digest(){ printf %s "$1" | sha256sum | cut -d' ' -f1; }
publish(){ printf %s "$1" | "${install[@]}" "$2"; }
reject(){ if publish "$@" 2>/dev/null;then exit 1;fi; }
pin=$(digest "$candidate")
reject "$candidate" "bad"
expanded=${candidate/false/true}
reject "$expanded" "$(digest "$expanded")"
test ! -e "$policy"
ln -s /etc/absent "$policy"
reject "$candidate" "$pin"
test -L "$policy" && test ! -e /etc/absent || exit 1
unlink "$policy"
publish "$candidate" "$pin"
before=$(stat -c '%i' "$policy")
reject "$candidate" "$pin"
test "$(stat -c '%i:%a:%u:%g:%h' "$policy")" = "$before:640:0:456:1"
test "$(cat "$policy")" = "$candidate"
test "$(ls -A /etc/insight-studio)" = studio-pair.json
echo 'Studio first install, no replacement and scope checks passed'
ISOLATED
