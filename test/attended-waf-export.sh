# Source in the isolated WAF fixture only. Inspect the single synthetic
# policy on the guest. No JSON, device messages or directory names leave it.
# Status 44 means unexpected blocking, 45 unexpected transparent.
check_export() (
 set +x
 umask 077
 ulimit -c 0 || exit 41
 [[ $# = 1 && ( $1 = enabled || $1 = disabled ) ]] || exit 40
 local dir file rc
 dir=$(mktemp -d /var/tmp/studio-guard-export.XXXXXXXX) || exit 41
 [[ "$dir" =~ ^/var/tmp/studio-guard-export\.[a-zA-Z0-9]{8}$ ]] || exit 41
 file=$dir/qa_guard.json
 clear_export(){
  local status=$?
  trap - EXIT
  trap '' HUP INT TERM
  rm -f -- "$file" && rmdir -- "$dir" || status=46
  exit "$status"
 }
 trap clear_export EXIT
 trap 'exit 47' HUP INT TERM
 [[ -d "$dir" && ! -L "$dir" && "$(stat -c %u:%a "$dir")" = "$EUID:700" &&
     ! -e "$file" && ! -L "$file" ]] || exit 41
 # Limit the writer and the parser separately. The reader enforces the
 # size again in case TMOS delegated the actual write to another process.
 (ulimit -f 16384 && timeout -k 2 20 tmsh -q save asm policy /Common/qa_guard json-file "$file") \
  </dev/null >/dev/null 2>&1 || exit 42
 rc=0
 timeout -k 1 5 python3 -I -S -B - "$file" "$1" <<'PY' >/dev/null 2>&1 || rc=$?
import json
import math
import os
import stat
import sys

def require(ok):
    if not ok:
        raise ValueError()

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def reject(_):
    raise ValueError()

def finite(raw):
    number = float(raw)
    require(math.isfinite(number))
    return number

def signature(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def inspect(path, want):
    limit = 16 * 1024 * 1024
    meta = os.lstat(path)
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid())
    require(stat.S_IMODE(meta.st_mode) in (0o400, 0o600) and 0 < meta.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(signature(os.fstat(fd)) == signature(meta))
        data = stream.read(limit + 1)
        require(len(data) == meta.st_size and signature(os.fstat(fd)) == signature(meta))
        require(signature(os.lstat(path)) == signature(meta))
    root = json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                      parse_constant=reject, parse_float=finite)
    # Reject escaped, unpaired surrogate code points even in nested values.
    json.dumps(root, ensure_ascii=False).encode('utf-8')
    require(type(root) is dict and set(root) == {'policy'})
    policy = root['policy']
    require(type(policy) is dict and policy.get('name') == 'qa_guard')
    require(policy.get('partition', 'Common') == 'Common')
    require(policy.get('fullPath', '/Common/qa_guard') == '/Common/qa_guard')
    mode = policy.get('enforcementMode')
    require(mode in ('blocking', 'transparent'))
    if want == 'disabled' and mode == 'blocking':
        return 44
    if want == 'enabled' and mode == 'transparent':
        return 45
    return 0

try:
    sys.exit(inspect(sys.argv[1], sys.argv[2]))
except Exception:
    sys.exit(43)
PY
 case "$rc" in 0|44|45) exit "$rc";; *) exit 43;; esac
) 2>/dev/null
