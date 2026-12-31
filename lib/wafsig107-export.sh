# Source in the isolated WAF fixture only. Inspect the single synthetic
# policy on the guest. No JSON, device messages or directory names leave it.
# 40 selector, 41 spool or reservation, 42 save request, 43 interpreter,
# 44 unexpected blocking, 45 unexpected transparent, 46 cleanup, 47 signal,
# 48 save timeout, 49 no file, 50 type/link, 51 owner, 52 permissions,
# 53 size, 54 I/O or drift, 55 JSON encoding/syntax, 56 policy wrapper,
# 57 name, 58 missing mode, 59 unknown mode, 60 duplicate key,
# 61 parser timeout, 62 wrong path or partition, 63 permission, 64 missing,
# 65 busy, 66 file, 67 syntax, 68 other policy error.
check_export() (
 set +x
 umask 077
 ulimit -c 0 || exit 41
 [[ $# = 1 && ( $1 = enabled || $1 = disabled ) ]] || exit 40
 # This build writes to /var/tmp by basename even with a directory.
 # Pre-create a private file in the sticky spool. Never use a policy
 # name as a filename, or export anything besides this synthetic fixture.
 local file rc marker pending=no
 case "$(stat -Lc %u:%a /var/tmp)" in 0:1777|"$EUID:700") :;; *) exit 41;; esac
 file=$(mktemp /var/tmp/studio-guard-XXXXXXXXXXXX.json) || exit 41
 [[ "$file" =~ ^/var/tmp/studio-guard-[a-zA-Z0-9]{12}\.json$ ]] || exit 41
 unlink_export(){
  # Check the directory entry's owner without dereferencing a link.
  if [[ -e "$file" || -L "$file" ]]; then
   [[ "$(stat -c %u -- "$file")" = "$EUID" ]] && rm -f -- "$file" || return 1
  fi
  [[ ! -e "$file" && ! -L "$file" ]]
 }
 clear_export(){
  local status=$? i
  trap - EXIT
  trap '' HUP INT TERM
  unlink_export || exit 46
  # A delegated save can outlive its client. On an unconfirmed write
  # watch only this basename for three seconds. Never retry the save
  # or turn a timeout into a verified result.
  if [[ "$pending" = yes ]]; then
   for i in 1 2 3 4 5 6; do
    sleep 0.5 && unlink_export || exit 46
   done
  fi
  exit "$status"
 }
 trap clear_export EXIT
 trap 'exit 47' HUP INT TERM
 [[ -f "$file" && ! -L "$file" && "$(stat -c %u:%a:%h:%s "$file")" = "$EUID:600:1:0" ]] || exit 41
 # Limit the writer and the parser separately. The reader enforces the
 # size again in case TMOS delegated the actual write to another process.
 rc=0
 local response
 pending=yes
 # Retain at most 8 KiB for classification. Drain the rest to avoid
 # sending a broken pipe to TMSH. Never forward any response text.
 response=$(set -o pipefail
  (ulimit -f 16384 && timeout -k 2 20 tmsh -q save asm policy /Common/qa_guard json-file "$file" overwrite </dev/null) 2>&1 |
   { head -c 8192 && cat >/dev/null; }
 ) || rc=$?
 case "$rc" in 0) if [[ -s "$file" ]];then pending=no;fi;; 124|137) exit 48;; 153) exit 42;; *)
  case "${response,,}" in
   *permission*|*denied*) exit 63;;
   *"not found"*|*"does not exist"*|*"cannot find"*) exit 64;;
   *"not ready"*|*pending*|*"in progress"*|*"not available"*) exit 65;;
   *"file"*|*"directory"*) exit 66;;
   *"invalid"*|*syntax*) exit 67;;
   *"policy"*) exit 68;;
   *) exit 42;;
  esac;;
 esac
 unset response
 # Python must positively confirm the field. A silent process returning
 # zero cannot substitute for the checker.
 marker=$(timeout -k 1 5 python3 -I -S -B - "$file" "$1" <<'PY' 2>/dev/null
import json,hashlib
import math
import os
import stat
import sys

def require(ok, status=55):
    if not ok:
        sys.exit(status)

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 60)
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
    try:
        meta = os.lstat(path)
    except FileNotFoundError:
        sys.exit(49)
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, 50)
    require(meta.st_uid == os.geteuid(), 51)
    require(stat.S_IMODE(meta.st_mode) in (0o400, 0o600, 0o644), 52)
    require(0 < meta.st_size <= limit, 53)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(signature(os.fstat(fd)) == signature(meta), 54)
        if stat.S_IMODE(meta.st_mode) == 0o644:
            os.fchmod(fd, 0o600)
            meta = os.fstat(fd)
            require(stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_nlink == 1, 52)
        data = stream.read(limit + 1)
        require(len(data) == meta.st_size and signature(os.fstat(fd)) == signature(meta), 54)
        require(signature(os.lstat(path)) == signature(meta), 54)
    root = json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                      parse_constant=reject, parse_float=finite)
    # Reject escaped, unpaired surrogate code points even in nested values.
    json.dumps(root, ensure_ascii=False).encode('utf-8')
    require(type(root) is dict and set(root) == {'policy'}, 56)
    policy = root['policy']
    require(type(policy) is dict, 56)
    require(policy.get('name') in ('qa_guard','/Common/qa_guard'), 57)
    require(policy.get('partition', 'Common') == 'Common', 62)
    require(policy.get('fullPath', '/Common/qa_guard') == '/Common/qa_guard', 62)
    require('enforcementMode' in policy, 58)
    mode = policy['enforcementMode']
    require(mode in ('blocking', 'transparent'), 59)
    if want == 'disabled' and mode == 'blocking':
        return 44
    if want == 'enabled' and mode == 'transparent':
        return 45

    # Inserted in the strict policy export parser after identity, partition
    # and enforcement checks. This file is not a separate executable.
    require(want == "enabled" and mode == "blocking")
    def inline(row):
        return type(row) is dict and "$action" not in row and "$ref" not in row
    def flags(obj,keys):
        if type(obj) is not dict: return "-"
        def value(k):
            if not k in obj: return "M"
            if obj[k] is True: return "T"
            if obj[k] is False: return "F"
            if obj[k]=="true": return "Y"
            if obj[k]=="false": return "N"
            return "X"
        return "".join(value(k) for k in keys.split())
    def focus(rows,key,val):
        if type(rows) is list:
            matches=[r for r in rows if type(r) is dict and str(r.get(key))==val]
            if len(matches)==1: return matches[0]
        return None
    stage = policy.get("signature-settings")
    block = policy.get("blocking-settings")
    vio=focus(block.get("violations"),"name","VIOL_ATTACK_SIGNATURE") if inline(block) else None
    sig=focus(policy.get("signatures"),"signatureId","200104718")
    diagnostic=" ".join(["FIELDS",flags(stage,"signatureStaging"),flags(vio,"alarm block"),flags(sig,"inPolicy performStaging enabled alarm block")])
    def verify(ok):
        if not ok:
            print(diagnostic)
            sys.exit(70)
    verify(inline(stage) and stage.get("signatureStaging") is True)
    blocking = policy.get("blocking-settings")
    overrides = policy.get("signatures")
    verify(type(overrides) is list and all(inline(v) for v in overrides))
    ids = [str(v.get("signatureId")) for v in overrides]
    verify(all(all(c in '0123456789' for c in i) and i.isdigit() and not i.startswith("0") and len(i) <= 10 and int(i) <= 4294967295 for i in ids))
    verify(len(ids) == len(set(ids)) and "200104718" in ids)
    rule = overrides[ids.index("200104718")]
    verify("inPolicy" not in rule or rule.get("inPolicy") is True or rule.get("inPolicy") == "true")
    verify(rule.get("performStaging") is False)
    verify(rule.get("enabled") is True)
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()

try:
    status = inspect(sys.argv[1], sys.argv[2])
    if type(status) is int:
        sys.exit(status)
    print('CHECKED ' + status)
except OSError:
    sys.exit(54)
except ValueError:
    sys.exit(55)
except Exception:
    sys.exit(43)
PY
 ) || rc=$?
 case "$rc" in
  0) [[ "$marker" =~ ^CHECKED\ ([a-f0-9]{64})$ ]] || exit 43; echo "${BASH_REMATCH[1]}";;
  44|45|49|5[0-9]|60|62) exit "$rc";;
  124|137) exit 61;;
  *) exit 43;;
 esac
) 2>/dev/null
