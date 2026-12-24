"""Disposable Linux storage for Windows browser tests. Only generated test tokens enter stdin."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

mode, port, node = sys.argv[1:]
if mode not in ("rc10", "unified") or not port.isdecimal() or not 1024 <= int(port) <= 65535:
    raise ValueError("Invalid fixture")
token = sys.stdin.readline().strip()
if not re.fullmatch("[a-f0-9]{48,64}", token):
    raise ValueError("Invalid test token")
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="studio-browser-") as root:
    path = Path(root) / "token"
    path.write_text(token)
    env = dict(PATH=os.environ["PATH"], HOME=root, STUDIO_DATA=root,
               TOKEN_FILE=str(path), BIND="127.0.0.1", PORT=port)
    args = [node]
    if mode == "unified":
        env.update(STUDIO_VERIFY_VE="yes", VE_HOST="192.0.2.52", VE_USER="fixture",
                   VE_PINS="/test/no-pins", VE_KEY="/test/no-identity")
        args += ["--require", "./test/verify-fixture.cjs"]
    else:
        env["REQUIRE_SANDBOX_PASS"] = "yes"
    with subprocess.Popen(args + ["server.mjs"], stdin=subprocess.DEVNULL, env=env) as proc:
        try:
            sys.stdin.readline()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
