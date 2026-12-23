"""Read-only lab diagnostics. Run on the VE with TMSH output on stdin.
Keep the resulting fingerprints private. Never authorize a write from them.
Compatible with the VE's Python 2 and local Python 3.
"""
from __future__ import print_function
import hashlib
import re
import sys


def inventory(raw):
    if not raw.strip() or not raw.endswith(b'\n'):
        raise ValueError('Missing or truncated inventory')
    records = re.split(br'\n(?=[a-z])', raw)
    result = [hashlib.sha256(raw).hexdigest()]
    for record in records:
        match = re.match(br'^([a-z][a-z0-9-]* [a-z][a-z0-9-]*)\s', record)
        if not match:
            raise ValueError('Unexpected TMSH record')
        result.append(match.group(1).decode('ascii') + ' ' +
                      hashlib.sha256(record).hexdigest())
    # Diagnostic only. Always retain the unmodified full digest above.
    # Do not emit individual passphrase fingerprints or accept this comparison
    # as restoration evidence.
    def mask(match):
        return re.sub(br'(?m)^    passphrase [^\n]+$',
                      b'    passphrase redacted', match.group(0))
    masked = re.sub(br'(?ms)^sys file ssl-key [^\n]+\n.*?^}', mask, raw)
    if masked != raw:
        result.append('diagnostic-only ' + hashlib.sha256(masked).hexdigest())
    return result


if __name__ == '__main__':
    for row in inventory(getattr(sys.stdin, 'buffer', sys.stdin).read()):
        print(row)
