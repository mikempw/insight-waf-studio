import test from 'node:test';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('isolated provider peer authentication, framing and deadlines',{skip:process.platform!=='linux'},()=>{
 execFileSync('/usr/bin/python3',['-I','-S','-B',fileURLToPath(new URL('rc76-peer.py',import.meta.url))],{
  timeout:5000,stdio:'pipe'
 });
});

for(const action of ['prepare','prepareReview'])test(action+' relays only null-nonce readiness messages',{skip:process.platform!=='linux'},()=>{
 const peer=fileURLToPath(new URL('../scripts/approval-peer.py',import.meta.url));
 const script=String.raw`
import json, os, runpy, socket, sys, tempfile, unittest
from concurrent.futures import ThreadPoolExecutor
peer = runpy.run_path(sys.argv[1])
check = unittest.TestCase()
def frame(nonce):
    data = {'observation': {}, 'inventory': 'b'*64} if sys.argv[2] == 'prepare' else {
        'binding': {}, 'samples': ['a'*64, 'b'*64], 'started': 1, 'finished': 2, 'receipt': {}}
    message = ['rc75/provider', sys.argv[2], nonce, 'a'*64, data]
    return json.dumps(message, separators=(',', ':')).encode()
with check.assertRaises(ValueError):
    peer['validate'](frame('00000000-0000-4000-8000-000000000000'))
uid = os.geteuid()
with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
    path = directory + '/internal.sock'
    listener.bind(path)
    os.chmod(path, 0o600)
    listener.listen(1)
    listener.settimeout(1)
    for reply in [b'"WAITING"', b'"READY"', b'"BOUND"', b'{"body":"READY"}']:
        front, client = socket.socketpair()
        with front, client, ThreadPoolExecutor(max_workers=1) as pool:
            client.settimeout(1)
            client.sendall(frame(None) + b'\n')
            result = pool.submit(peer['relay'], front, uid, uid, path)
            backend, _ = listener.accept()
            with backend:
                backend.settimeout(1)
                check.assertEqual(peer['receive'](backend, peer['time'].monotonic()+1, True), frame(None))
                backend.sendall(reply)
            if reply in (b'"WAITING"', b'"READY"'):
                result.result(timeout=1)
                check.assertEqual(client.recv(4096), reply)
            else:
                with check.assertRaises(ValueError):
                    result.result(timeout=1)
`;
 execFileSync('/usr/bin/python3',['-I','-S','-B','-c',script,peer,action],{timeout:5000,stdio:'pipe'});
});
