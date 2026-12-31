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


def read_inventory(scoped):
    # Independently sample the same two fixed views as the worker.
    query = ('cd /Common; list security bot-defense profile api-access-strict-mitigation'
             if scoped else 'cd /; list recursive')
    limit = 768 * 1024 if scoped else 32 * 1024 * 1024
    with subprocess.Popen(['timeout', '-k', '1', '15', 'tmsh', '-q', '-c', query],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        data = child.stdout.read(limit + 1)
        if len(data) > limit:
            child.kill()
            raise ValueError()
        require(child.wait() == 0)
    require((data.endswith(b'\n') or (scoped and not data)) and b'\0' not in data)
    return data


def same_boot(expected):
    with open('/proc/sys/kernel/random/boot_id', 'rb') as source:
        require(digest(source.read(128)) == expected)


def scoped_projection(data, state):
    # Match COMPLETE peer semantics without invoking the worker parser.
    # Shell command substitution strips the final LF from the peer list.
    rows = data.split(b'\n')
    require(rows.pop() == b'' and len(rows) < 768 and len(rows) % 3 == 0)
    peers, names = [], set()
    for i in range(0, len(rows), 3):
        header, field, close = rows[i:i + 3]
        match = re.fullmatch(rb'security bot-defense profile (?:/?Common/)?([A-Za-z0-9_][A-Za-z0-9_.-]{0,126}) \{', header)
        require(match and close == b'}' and re.fullmatch(rb'    api-access-strict-mitigation (enabled|disabled)', field))
        name = match.group(1)
        require(name.lower() not in names)
        names.add(name.lower())
        if name.lower() == b'qa_bot':
            require(name == b'qa_bot' and field == b'    api-access-strict-mitigation disabled')
        else:
            peers.append(b'/Common/' + name + b' ' + field[4:])
    require((b'qa_bot' in names) == (state != 'ABSENT'))
    return digest(b'\n'.join(peers))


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


def capture(expected_boot, baseline=None, expected_peers=None):
    same_boot(expected_boot)
    scoped = read_inventory(True)
    data = read_inventory(False)
    same_boot(expected_boot)
    require(data.endswith(b'\n') and b'\0' not in data)
    raw = data[:-1].split(b'\n')
    if baseline is not None:
        for key in fixture:
            require(raw.count(key + b' {') == 1)
    state, peers = profile(raw)
    raw_hash = lines_hash(peers)
    scoped_hash = scoped_projection(scoped, state)
    combined = digest(target[:-2] + b'\n' + scoped_hash.encode('ascii') + b'\n' + bytes.fromhex(raw_hash))
    if baseline is not None:
        require(state == 'ABSENT' and raw_hash == baseline and combined == expected_peers)
    return state, raw_hash, combined, summarize(peers)


def compare(before, after):
    _, raw, combined, groups = before
    state, raw_after, combined_after, changed = after
    result = ['BOT107', state, 'RAW_SAME' if raw == raw_after else 'RAW_DIFF',
              'PEERS_SAME' if combined == combined_after and raw == raw_after else 'PEERS_DIFF']
    for tag in sorted(set(groups) | set(changed)):
        if groups.get(tag) == changed.get(tag):
            continue
        first = groups.get(tag, (0,))[0]
        last = changed.get(tag, (0,))[0]
        result.append(tag + ('_MORE' if last > first else '_LESS' if last < first else '_EDIT'))
    if len(result) == 4 and result[3] == 'PEERS_DIFF':
        result.append('ORDER' if raw != raw_after else 'BOT_EDIT')
    return ' '.join(result)


def main(boot, baseline, expected_peers):
    os.environ.pop('LC_ALL', None)
    require(all(re.fullmatch('[0-9a-f]{64}', item) for item in (boot, baseline, expected_peers)))
    before = capture(boot, baseline, expected_peers)
    print('READY', flush=True)
    require(sys.stdin.readline(16) == 'COMPARE\n')
    print(compare(before, capture(boot)), flush=True)


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except Exception:
        sys.exit(1)
