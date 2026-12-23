"""Linux peer authentication for the independent authority's private provider."""
import json
import os
import pwd
import re
import socket
import stat
import struct
import sys
import time

PATH = "/run/insight-approvals/provider.sock"
BACKEND = "/run/insight-provider/internal.sock"
LIMIT = 32768
BUDGET = 0.70
LEASE = ("preflight", "window", "check")
SIGN = ("attest", "decide", "review")
PREPARATIONS = ("prepare", "prepareReview")


def require(ok):
    if not ok:
        raise ValueError("Refused")


def authenticate(link, uid):
    cred = struct.Struct("=iII")
    pid, actual, _ = cred.unpack(link.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, cred.size))
    require(pid > 0 and actual == uid)


def integer(raw):
    value = int(raw)
    require(abs(value) <= 9007199254740991)
    return value


def reject(_):
    raise ValueError("Invalid number")


def compact(raw):
    value = json.loads(raw.decode("utf8"), parse_int=integer, parse_float=reject, parse_constant=reject)
    require(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf8") == raw)
    return value


def validate(raw):
    frame = compact(raw)
    require(isinstance(frame, list) and len(frame) == 5)
    domain, action, nonce, digest, data = frame
    require(domain == "rc75/provider" and isinstance(data, dict))
    require(isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest))
    if action in LEASE:
        require(isinstance(nonce, str) and re.fullmatch(
            "[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", nonce))
    else:
        require((action in PREPARATIONS or action in SIGN) and nonce is None)
    return action


def timed(link, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0)
    link.settimeout(remaining)
    return link


def receive(link, deadline, line):
    data = bytearray()
    while True:
        part = timed(link, deadline).recv(8192)
        if not part:
            require(not line and data)
            return bytes(data)
        data.extend(part)
        require(len(data) <= LIMIT + int(line))
        if line and b"\n" in part:
            require(data.index(10) == len(data) - 1)
            return bytes(data[:-1])


def relay(client, authority, provider, path):
    deadline = time.monotonic() + BUDGET
    authenticate(client, authority)
    raw = receive(client, deadline, True)
    action = validate(raw)
    parent = os.path.dirname(path)
    directory = os.lstat(parent)
    require(os.path.realpath(parent) == parent and stat.S_ISDIR(directory.st_mode))
    require(directory.st_uid == provider and stat.S_IMODE(directory.st_mode) == 0o700)
    endpoint = os.lstat(path)
    require(stat.S_ISSOCK(endpoint.st_mode) and stat.S_IMODE(endpoint.st_mode) == 0o600)
    require(endpoint.st_uid == provider and endpoint.st_nlink == 1)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as link:
        timed(link, deadline).connect(path)
        authenticate(link, provider)
        timed(link, deadline).sendall(raw + b"\n")
        reply = receive(link, deadline, False)
        result = compact(reply)
        if action in PREPARATIONS:
            require(result in ("WAITING", "READY"))
    timed(client, deadline).sendall(reply)


def main():
    require(len(sys.argv) == 1 and os.environ.get("LISTEN_PID") == str(os.getpid()))
    require(os.environ.get("LISTEN_FDS") == "1")
    provider = pwd.getpwnam("insight-provider").pw_uid
    authority = pwd.getpwnam("insight-authority").pw_uid
    require(provider > 0 and authority > 0 and provider != authority)
    require(os.getuid() == os.geteuid() == provider)
    with socket.socket(fileno=3) as listener:
        require(listener.family == socket.AF_UNIX and listener.type == socket.SOCK_STREAM)
        require(listener.getsockname() == PATH and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
        while True:
            client, _ = listener.accept()
            with client:
                try:
                    relay(client, authority, provider, BACKEND)
                except (OSError, ValueError, RecursionError):
                    print("Approval relay denied", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
