"""Isolated Linux Unix-domain socket checks, no system user or service changes."""
import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("peer", Path(__file__).resolve().parents[1] / "scripts/approval-peer.py")
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)
REQUEST = b'["rc75/provider","check","00000000-0000-4000-8000-000000000000","' + b'a'*64 + b'",{}]'


class Tests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = directory.name + '/internal.sock'
        self.listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.listener.close)
        self.listener.bind(self.path)
        os.chmod(self.path, 0o600)
        self.listener.listen(1)
        self.listener.settimeout(1)
        self.uid = os.geteuid()
        self.client, self.front = socket.socketpair()
        self.addCleanup(self.client.close)
        self.addCleanup(self.front.close)
        self.client.settimeout(1)

    def test_credential(self):
        peer.authenticate(self.front, self.uid)
        with self.assertRaises(ValueError):
            peer.relay(self.front, self.uid + 1, self.uid, self.path)

    def test_bad_mode(self):
        os.chmod(self.path, 0o660)
        self.client.sendall(REQUEST + b'\n')
        with self.assertRaises(ValueError):
            peer.relay(self.front, self.uid, self.uid, self.path)

    def test_deadline(self):
        start = time.monotonic()
        self.client.sendall(REQUEST)
        with self.assertRaises(TimeoutError):
            peer.relay(self.front, self.uid, self.uid, self.path)
        self.assertLess(time.monotonic()-start, 0.85)

    def test_framing(self):
        for value in (b'x'*32769+b'\n', REQUEST+b'\n'+REQUEST+b'\n'):
            with self.subTest(value=len(value)):
                self.client.sendall(value)
                with self.assertRaises(ValueError):
                    peer.relay(self.front, self.uid, self.uid, self.path)

    def test_message(self):
        peer.validate(REQUEST)
        for value in (REQUEST+b' ', REQUEST.replace(b'check',b'execute'),
                      REQUEST.replace(b'{}', b'{"a":1,"a":2}'),
                      REQUEST.replace(b'{}', b'{"b":NaN}'),
                      REQUEST.replace(b'{}', b'{"b":9007199254740992}'),
                      REQUEST.replace(b'check',b'review')):
            with self.assertRaises(ValueError):
                peer.validate(value)

    def exchange(self, response):
        from concurrent.futures import ThreadPoolExecutor
        self.client.sendall(REQUEST + b'\n')
        with ThreadPoolExecutor(max_workers=1) as worker:
            job = worker.submit(peer.relay, self.front, self.uid, self.uid, self.path)
            backend, _ = self.listener.accept()
            with backend:
                self.assertEqual(backend.recv(4096), REQUEST+b'\n')
                backend.sendall(response)
            job.result(timeout=1)

    def test_forward(self):
        self.exchange(b'{"test":1}')
        self.assertEqual(self.client.recv(4096), b'{"test":1}')

    def test_reply(self):
        with self.assertRaises(ValueError):
            self.exchange(b'{} \n')

    def test_activation_required(self):
        with self.assertRaises(ValueError):
            peer.main()


unittest.main()
