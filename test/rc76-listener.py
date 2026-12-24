# Simulate systemd socket activation inside the disposable test container.
import os
import socket
import sys

assert os.path.exists('/.dockerenv') and os.getcwd() == '/tmp/lab'
path = '/run/insight-approvals/provider.sock'
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(4)
os.chown(path, 0, 2001)
os.chmod(path, 0o660)
os.setgroups([])
os.setgid(2005)
os.setuid(2005)
os.dup2(s.fileno(), 3)
os.set_inheritable(3, True)
os.execve(sys.executable, [sys.executable, '-I', '-S', '-B', 'scripts/approval-peer.py'],
          {'LISTEN_PID':str(os.getpid()), 'LISTEN_FDS':'1'})
