"""Read-only disposable lab comparison. Keep all inventory bytes on guest."""
import hashlib
import os
import re
import subprocess
import sys
from collections import defaultdict


def require(ok):
    if not ok:
        raise ValueError()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_inventory():
    # One bounded recursive read per phase. No file or cached inventory.
    limit = 32 * 1024 * 1024
    with subprocess.Popen(['timeout', '-k', '1', '15', 'tmsh', '-q', '-c', 'cd /; list recursive'],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        data = child.stdout.read(limit + 1)
        if len(data) > limit:
            child.kill()
            raise ValueError()
        require(child.wait() == 0)
    require(data.endswith(b'\n') and b'\0' not in data)
    return data


def same_boot(expected):
    with open('/proc/sys/kernel/random/boot_id', 'rb') as source:
        require(digest(source.read(128)) == expected)


# Same narrow timestamp projection as lib/plan-times.sh. No other bytes
# are normalized. Track the exact raw comparison separately.
def stable(lines):
    virtual = False
    result = []
    for line in lines:
        if re.fullmatch(rb'ltm virtual [^ ]+ \{', line):
            virtual = True
        elif line.startswith(b'}'):
            virtual = False
        if virtual and re.fullmatch(rb'    last-modified-time \d{4}-\d\d-\d\d:\d\d:\d\d:\d\d', line):
            line = b'    last-modified-time <device-time>'
        result.append(line)
    return result


target = b'security bot-defense profile Common/qa_bot {'
pin = '351792993586645532c28ac4614b38ef89251b5661e2fd33801a2b5d9bd2aa9b'
fixture = (b'net vlan Common/qa_client', b'net vlan Common/qa_server',
           b'net self Common/qa_front', b'net self Common/qa_back',
           b'ltm node Common/qa_backend_a', b'ltm node Common/qa_backend_b',
           b'ltm pool Common/qa_origin', b'ltm virtual Common/qa_vip')


def lines_hash(lines):
    return digest(b'\n'.join(lines) + b'\n')


def profile(lines):
    # Unindented page content is never a sibling if the complete fixed
    # stanza matches. An unrecognized stanza is never subtracted.
    positions = [i for i, line in enumerate(lines)
                 if re.match(rb'^security bot-defense profile (?:/?Common/)?qa_bot(?: |$)', line)]
    if not positions:
        return 'ABSENT', lines
    i = positions[0]
    block = lines[i:i + 83]
    if (len(positions) != 1 or len(block) != 83 or block[0] != target or block[-1] != b'}'
            or b'}' in block[:-1] or lines_hash(block) != pin):
        return 'VARIANT', lines
    return 'PINNED', lines[:i] + lines[i + 83:]


# These fixed labels describe namespaces, never a device-supplied token.
labels = (
    (b'security bot-defense ', 'BOT'), (b'security log ', 'LOG'), (b'security ', 'SECURITY'),
    (b'apm url-filter ', 'FILTER'), (b'apm ', 'APM'), (b'asm ', 'ASM'),
    (b'ltm virtual-address ', 'VADDR'), (b'ltm virtual ', 'VIRTUAL'), (b'ltm pool ', 'POOL'),
    (b'ltm node ', 'NODE'), (b'ltm ', 'LTM'), (b'net ', 'NET'), (b'sys ', 'SYS'),
    (b'auth ', 'AUTH'), (b'cm ', 'CM'))


def summarize(lines):
    # Best-effort namespace attribution only. The exact aggregate comparison
    # includes every line even if a multiline value resembles a header.
    groups = defaultdict(list)
    label = 'OTHER'
    for line in lines:
        if re.match(rb'^[a-z][a-z0-9-]* .* \{(?: \})?$', line):
            label = next((tag for prefix, tag in labels if line.startswith(prefix)), 'OTHER')
        groups[label].append(line)
    return {tag: (len(body), lines_hash(body)) for tag, body in groups.items()}


def capture(expected_boot, baseline=None):
    same_boot(expected_boot)
    data = read_inventory()
    same_boot(expected_boot)
    raw = data[:-1].split(b'\n')
    if baseline is not None:
        for key in fixture:
            require(raw.count(key + b' {') == 1)
    state, peers = profile(raw)
    normalized = stable(peers)
    if baseline is not None:
        require(state == 'ABSENT' and lines_hash(normalized) == baseline)
    return state, lines_hash(peers), lines_hash(normalized), summarize(normalized)


def compare(before, after):
    _, raw, stable_hash, groups = before
    state, raw_after, stable_after, changed = after
    result = ['BOT107', state, 'RAW_SAME' if raw == raw_after else 'RAW_DIFF',
              'PEERS_SAME' if stable_hash == stable_after else 'PEERS_DIFF']
    for tag in sorted(set(groups) | set(changed)):
        if groups.get(tag) == changed.get(tag):
            continue
        first = groups.get(tag, (0,))[0]
        last = changed.get(tag, (0,))[0]
        result.append(tag + ('_MORE' if last > first else '_LESS' if last < first else '_EDIT'))
    if len(result) == 4 and stable_hash != stable_after:
        result.append('ORDER')
    return ' '.join(result)


def main(boot, baseline):
    os.environ.pop('LC_ALL', None)
    require(all(re.fullmatch('[0-9a-f]{64}', item) for item in (boot, baseline)))
    before = capture(boot, baseline)
    print('READY', flush=True)
    require(sys.stdin.readline(16) == 'COMPARE\n')
    print(compare(before, capture(boot)), flush=True)


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except Exception:
        sys.exit(1)
