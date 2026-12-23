"""Attended read-only qualification with an independently verified leaf pin."""
import warnings
import getpass, hashlib, http.client, ipaddress, json, re, ssl, sys
from base64 import b64encode
from pathlib import Path

def inspect(host, user, fingerprint):
    host = str(ipaddress.IPv4Address(host))
    pin = bytes.fromhex(fingerprint.replace(':', ''))
    if len(pin) != 32 or not re.fullmatch(r'[A-Za-z0-9_.-]+', user):
        raise ValueError('Expected a SHA-256 fingerprint and an account name')
    # Bootstrap the exact pinned leaf without sending any HTTP bytes.
    bootstrap = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    bootstrap.check_hostname = False
    bootstrap.verify_mode = ssl.CERT_NONE
    peer = http.client.HTTPSConnection(host, context=bootstrap, timeout=8)
    peer.connect()
    cert = peer.sock.getpeercert(True)
    peer.close()
    if hashlib.sha256(cert).digest() != pin:
        raise ValueError('Unexpected TLS identity')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(cert))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    def connect():
        c = http.client.HTTPSConnection(host, context=context, timeout=10)
        c.connect()
        if c.sock.getpeercert(True) != cert:
            c.close()
            raise ValueError('Certificate changed')
        return c
    connect().close()
    if not sys.stdin.isatty():
        raise ValueError('Use an interactive terminal')
    warnings.simplefilter('error', getpass.GetPassWarning)
    token = b64encode((user + ':' + getpass.getpass('Management password: ')).encode()).decode()
    def read(route):
        c = connect()
        try:
            c.request('GET', '/mgmt/tm/' + route + '?$top=1&$select=kind',
                      headers={'Authorization':'Basic ' + token, 'Accept':'application/json'})
            response = c.getresponse()
            if response.status in (400,404):
                message = response.read(65536).lower()
                for phrase, reason in [(b'not provisioned','NOT_PROVISIONED'),(b'not licensed','NOT_LICENSED'),
                                       (b'syntax error','SYNTAX'),(b'not found','NOT_FOUND'),
                                       (b'unknown','UNKNOWN'),(b'unexpected argument','ARGUMENT')]:
                    if phrase in message:
                        return str(response.status) + '_' + reason
            if response.status != 200:
                return str(response.status)
            data = json.loads(response.read(1048576))
            if data.get('code') or data.get('errorStack'):
                return 'ERROR'
            if isinstance(data.get('items'), list):
                return 'OBJECTS' if data['items'] else 'EMPTY'
            return 'KIND' if data.get('kind') else 'UNKNOWN'
        finally:
            c.close()
    routes = json.loads(Path(__file__).with_name('ve-rest-routes.json').read_text())
    if not all(re.fullmatch(r'[a-z0-9/-]+', path) for path in routes.values()):
        raise ValueError('Invalid read route')
    for key, route in routes.items():
        status = read(route)
        print(key, status, flush=True)
        if status in ('401','429'):
            break

if __name__ == '__main__':
    inspect(*sys.argv[1:])
