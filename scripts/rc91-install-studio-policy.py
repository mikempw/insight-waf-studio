"""Publish the reviewed Studio pair policy once. No device or journal access."""
import hashlib
import json
import os
import secrets
import stat
import sys


def require(valid):
    if not valid:
        raise ValueError("Studio pair policy refused")


def validate(blob, pin):
    require(0 < len(blob) <= 16384 and hashlib.sha256(blob).hexdigest() == pin)
    rules = json.loads(blob)
    require(blob == json.dumps(rules, separators=(",", ":")).encode())
    require(list(rules) == [
        "schema", "purpose", "uid", "gid", "enrollment", "journalInode",
        "drafts", "pairSize", "permissions", "deviceWrite", "signing", "release"
    ])
    for key in ("uid", "gid", "schema", "pairSize"):
        require(type(rules[key]) is int and 0 < rules[key] < 4294967295)
    require(rules["schema"] == 1 and rules["purpose"] == "studio-paired-management")
    require(rules["pairSize"] == 2 and rules["permissions"] == [
        "local-check", "attended-inspection", "encrypted-preservation", "independent-disposition"
    ])
    require(all(rules[key] is False for key in ("deviceWrite", "signing", "release")))
    inode = rules["journalInode"]
    require(isinstance(inode, str) and inode.isascii() and inode.isdigit() and not inode.startswith("0"))
    for key in ("enrollment", "drafts"):
        value = rules[key]
        require(isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef"))
    return rules["gid"]


def install():
    require(sys.platform == "linux" and os.getuid() == os.geteuid() == 0 and len(sys.argv) == 2)
    data = sys.stdin.buffer.read(16385)
    group = validate(data, sys.argv[1])
    directory = "/etc/insight-studio"
    for path in ("/", "/etc", directory):
        info = os.lstat(path)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    parent = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        temp = ".studio-pair-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            require(os.write(fd, data) == len(data))
            os.fchown(fd, 0, group)
            os.fchmod(fd, 0o640)
            os.fsync(fd)
            os.link(temp, "studio-pair.json", src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.close(fd)
            os.unlink(temp, dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(parent)


if __name__ == "__main__":
    try:
        install()
    except Exception:
        sys.exit("Studio pair installation unconfirmed. Inspect locally before retrying.")
    print("Studio pair policy installed. Run the controller check before use.")
