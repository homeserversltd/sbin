"""Rsync remote shell for the paired box-sync HTTP-upgrade endpoint."""
import ipaddress
import os
import re
import select
import shlex
import socket
import sys
import time

from agathodaimon._envelope import wipe_bytes
from agathodaimon.storage.backup.mirror.tunnel import relay

PAIR_MAC = re.compile(rb"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
CREDENTIAL_FD = "CADUCEUS_BOX_SYNC_CREDENTIAL_FD"
STATUS_FD = "CADUCEUS_BOX_SYNC_STATUS_FD"
IPV4 = "CADUCEUS_BOX_SYNC_IPV4"
PORT = "CADUCEUS_BOX_SYNC_PORT"
PEER_UNKNOWN = b"box-sync-peer-unknown"
BOUND = 600
CREDENTIAL_LIMIT = 4000  # Keep one MAC/LF/token frame within PIPE_BUF.


def valid_credential(mac, token):
    return (PAIR_MAC.fullmatch(mac) is not None and bool(token)
            and len(mac) + 1 + len(token) <= CREDENTIAL_LIMIT
            and all(33 <= byte <= 126 for byte in token))


def _pair_frame(buf):
    fd = int(os.environ[CREDENTIAL_FD])
    if fd < 3:
        raise ValueError("invalid descriptor")
    used = 0
    deadline = time.monotonic() + 15
    try:
        while used < len(buf):
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise ValueError("incomplete pair frame")
            count = os.readv(fd, [memoryview(buf)[used:]])
            if not count:
                break
            used += count
    finally:
        os.close(fd)
    split = buf.index(10, 0, used)
    mac, token = memoryview(buf)[:split], memoryview(buf)[split + 1:used]
    if not valid_credential(mac, token):
        raise ValueError("invalid pair frame")
    return mac, token


def _status_fd():
    try:
        fd = int(os.environ[STATUS_FD])
        if fd >= 3:
            # Check the inherited descriptor before the socket could reuse it.
            os.fstat(fd)
            return fd
    except (KeyError, ValueError, OSError, OverflowError):
        pass
    return None


def _upgraded(sock, status_fd):
    # Do not prefetch rsync bytes beyond the end of the HTTP response head.
    header = bytearray()
    deadline = time.monotonic() + 15
    while len(header) < 16384 and not header.endswith(b"\r\n\r\n"):
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        sock.settimeout(left)
        byte = sock.recv(1)
        if not byte:
            return False
        header.extend(byte)
    if not header.endswith(b"\r\n\r\n"):
        return False
    status, *lines = header.split(b"\r\n")
    words = status.split()[:2]
    if words == [b"HTTP/1.1", b"401"] and status_fd is not None:
        try:
            os.write(status_fd, PEER_UNKNOWN)
        except OSError:
            pass
    if words != [b"HTTP/1.1", b"101"]:
        return False
    fields = {}
    for line in lines:
        if b":" in line:
            name, value = line.split(b":", 1)
            fields.setdefault(bytes(name).lower(), []).extend(value.lower().split(b","))
    return (b"caduceus-rsync" in [word.strip() for word in fields.get(b"upgrade", ())]
            and b"upgrade" in [word.strip() for word in fields.get(b"connection", ())])


def main():
    pair = bytearray(CREDENTIAL_LIMIT + 1)
    request = bytearray()
    try:
        command = shlex.join(sys.argv[2:]).encode("utf-8")
        if not command or len(command) > 4096 or any(c in command for c in (0, 10, 13)):
            return 1
        host = str(ipaddress.IPv4Address(os.environ[IPV4]))
        port = int(os.environ[PORT])
        if not 0 < port < 65536:
            return 1
        mac, token = _pair_frame(pair)
        status_fd = _status_fd()
        request.extend(b"POST /api/v1/storage/backup/box-sync/receive HTTP/1.1\r\nHost: ")
        request.extend(f"{host}:{port}".encode("ascii"))
        request.extend(b"\r\nConnection: upgrade\r\nUpgrade: caduceus-rsync\r\nx-caduceus-pair-mac: ")
        request.extend(bytes(mac).lower())
        request.extend(b"\r\nx-caduceus-pair-credential: ")
        request.extend(token)
        request.extend(b"\r\nContent-Length: 0\r\n\r\n")
        with socket.create_connection((host, port), timeout=15) as sock:
            try:
                sock.sendall(request)
            finally:
                wipe_bytes(request)
                wipe_bytes(pair)
            if not _upgraded(sock, status_fd):
                return 1  # Never surface a remote response body or header value.
            sock.settimeout(15)
            sock.sendall(command + b"\n")
            return relay(sock, BOUND)
    except (OSError, ValueError, KeyError, OverflowError):
        return 1
    finally:
        wipe_bytes(pair)
        wipe_bytes(request)


if __name__ == "__main__":
    raise SystemExit(main())
