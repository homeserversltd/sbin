"""Push the selected owner folders to the proved HomeServer's NAS."""
import http.client
from importlib import import_module
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import subprocess
import sys
import time

from agathodaimon._deed import send
from agathodaimon._envelope import attach, read_fields, wipe_bytes
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.ruyi import read_perspective, read_scratch_gateway
from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential
from agathodaimon._nidus.receipt_fields import nullable_signal

_folders = import_module("agathodaimon.storage.backup.box-sync.folders.index")
_tunnel = import_module("agathodaimon.storage.backup.box-sync.tunnel")
_HOME = "/home/owner"
_UNAVAILABLE = "box-sync-unavailable"
_NUMBER = rb"([0-9][0-9,]{0,26})"
_FILES = re.compile(rb"Number of files: " + _NUMBER + rb"(?: \(([^)]*)\))?")
_DIRS = re.compile(rb"(?:^|, )dir: " + _NUMBER + rb"(?:, |$)")
_SIZE = re.compile(rb"Total file size: " + _NUMBER + rb" bytes?")


class _PeerUnknown(Exception):
    pass


def _result(outcome, signal="none", *, folders=(), count=None, size=None):
    return {"ok": outcome in {"ok", "skipped", "planned"}, "outcome": outcome,
            "foldersSynced": list(folders), "fileCount": count, "totalBytes": size,
            "first_missing_signal": nullable_signal(signal)}


def _read_object(path):
    with _folders._home.open_directory(path.parent) as fd:
        return _folders._read_config(fd, path.name)[1]


def _default_gateway():
    candidates = []
    for line in Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]:
        row = line.split()
        if len(row) >= 8 and row[1] == row[7] == "00000000" and int(row[3], 16) & 3 == 3:
            ip = ipaddress.IPv4Address(int(row[2], 16).to_bytes(4, "little"))
            if int(ip):
                candidates.append((int(row[6]), ip))
    return min(candidates)[1]


def _prove_home(root, config):
    if root == Path("/"):
        perspective = read_perspective(require_gateway=True)
        seat = perspective["gateway_seat"] if perspective is not None else None
    else:
        seat = read_scratch_gateway(root / "etc/appliance/ruyi.json")
    if seat is None:
        raise ValueError("gateway identity missing")
    host = _default_gateway() if root == Path("/") else ipaddress.IPv4Address("127.0.0.1")
    mac = seat["mac"].encode("ascii")
    if not _tunnel.PAIR_MAC.fullmatch(mac):
        raise ValueError("gateway identity missing")
    port = seat.get("caduceus_port")
    if type(port) is not int or not 0 < port < 65536:
        port = config.get("caduceus", {}).get("seat_port")
    if type(port) is not int or not 0 < port < 65536:
        if root != Path("/"):
            raise ValueError("scratch seat port missing")
        port = 8787
    conn = http.client.HTTPConnection(str(host), port, timeout=5)
    try:
        conn.request("GET", "/api/v1/ruyi?seat=1", headers={"Connection": "close"})
        with conn.getresponse() as reply:
            body = reply.read(65537)
            if reply.status != 200 or len(body) > 65536:
                raise ValueError("gateway not proven")
        value = json.loads(body)
        remote = value["seat"]["mac"]
        if value["ok"] is not True or value["service"] != "caduceus" or remote.lower() != mac.decode("ascii").lower():
            raise ValueError("gateway not proven")
    finally:
        conn.close()
    return str(host), port


def _export_pair(root):
    if root == Path("/"):
        return export_credential("backup_pair")
    exporter = root / "vault/keyman/keyman"
    if exporter.resolve(strict=True) != exporter or not exporter.is_file() or not os.access(exporter, os.X_OK):
        raise ValueError("scratch exporter unavailable")
    return export_credential("backup_pair", scratch_root=root, exporter=exporter)


def _count(value):
    return int(value.replace(b",", b""))


def _stats(stdout):
    files = size = None
    start = True
    while chunk := stdout.readline(4096):
        if start and chunk.endswith(b"\n"):
            line = chunk.rstrip(b"\n")
            if match := _FILES.fullmatch(line):
                dirs = _DIRS.search(match[2] or b"")
                files = _count(match[1]) - (_count(dirs[1]) if dirs else 0)
            elif match := _SIZE.fullmatch(line):
                size = _count(match[1])
        start = chunk.endswith(b"\n")
    return files, size


def _copy(root, home_fd, folders, host, port, mac, token, dry_run):
    # Keyman needs root; the live rsync sender only needs the owner's folders.
    identity = {}
    if root == Path("/"):
        account = pwd.getpwnam("owner")
        identity = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}
    read_fd, write_fd = os.pipe()
    try:
        try:
            if os.writev(write_fd, (mac, b"\n", token)) != len(mac) + 1 + len(token):
                raise OSError("incomplete pair frame")
        finally:
            os.close(write_fd)
            wipe_bytes(mac)
            wipe_bytes(token)
        shelf = Path(__file__).resolve().parents[5]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PYTHONPATH": str(shelf),
               "PYTHONDONTWRITEBYTECODE": "1", _tunnel.CREDENTIAL_FD: str(read_fd),
               _tunnel.IPV4: host, _tunnel.PORT: str(port)}
        # Do not import from the backed-up home or the owner's site packages.
        shell = shlex.join([sys.executable, "-P", "-S", "-m", "agathodaimon.storage.backup.box-sync.tunnel"])
        argv = ["/usr/bin/rsync", "-aR", "--stats", "--timeout=600", "-x", "--no-D",
                "--no-owner", "--no-group", "-e", shell]
        if dry_run:
            argv.append("-n")
        # ./ forces local operands even when a selected filename contains a colon.
        argv.extend(["--", *("./" + path for path in folders), "homeserver:/"])
        status_read, status_write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            try:
                env[_tunnel.STATUS_FD] = str(status_write)
                child = subprocess.Popen(argv, cwd=f"/proc/self/fd/{home_fd}", stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         pass_fds=(read_fd, status_write), env=env, **identity)
            finally:
                os.close(status_write)
            with child:
                count, size = _stats(child.stdout)
                returncode = child.wait()
                try:
                    status = os.read(status_read, len(_tunnel.PEER_UNKNOWN) + 1)
                except OSError:
                    status = b""
                if status == _tunnel.PEER_UNKNOWN:
                    raise _PeerUnknown
                if returncode or count is None or count < 0 or size is None:
                    raise ValueError("rsync did not return valid stats")
                return count, size
        finally:
            os.close(status_read)
    finally:
        os.close(read_fd)


def _push(root, config, folders, dry_run):
    home = _folders._home
    try:
        with home.open_directory(root / _HOME.lstrip("/")) as home_fd:
            dev = os.fstat(home_fd).st_dev
            for folder in folders:
                parts = home.relative_parts(folder)
                if not parts:
                    raise ValueError("empty folder name")
                with home.open_beneath(home_fd, parts, dev):
                    pass
            try:
                host, port = _prove_home(root, config)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
                    RecursionError, home.FolderError, http.client.HTTPException):
                return _result("refused", "box-sync-home-unproven")
            mac = token = None
            try:
                try:
                    mac, token = _export_pair(root)
                    if not _tunnel.valid_credential(mac, token):
                        raise ValueError("invalid pair credential")
                except (OSError, ValueError, RuntimeError, KeymanExportError):
                    return _result("refused", "box-sync-credential-unavailable")
                try:
                    count, size = _copy(root, home_fd, folders, host, port, mac, token, dry_run)
                except _PeerUnknown:
                    return _result("refused", _tunnel.PEER_UNKNOWN.decode("ascii"))
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    return _result("failed", "box-sync-rsync-failed")
            finally:
                for buffer in (mac, token):
                    if buffer is not None:
                        wipe_bytes(buffer)
    except (OSError, ValueError, home.FolderError):
        return _result("refused", _UNAVAILABLE)
    return _result("planned" if dry_run else "ok", folders=() if dry_run else folders,
                   count=count, size=size)


def _run(dry_run):
    started = time.monotonic()
    root = runtime_root()
    config = _read_object(appliance_runtime_path("config"))
    folders = _folders._selection(config).get("folders", [])
    if not isinstance(folders, list) or not all(isinstance(folder, str) for folder in folders):
        return _result("refused", _UNAVAILABLE)
    if not folders:
        return _result("skipped", "box-sync-no-folders")
    result = _push(root, config, list(dict.fromkeys(folders)), dry_run)
    if not dry_run:
        offered = send("box-sync", "push", result["ok"], target="nas",
                       duration_ms=int((time.monotonic() - started) * 1000),
                       outcome=result["outcome"], signal=result["first_missing_signal"],
                       counts={"file_count": result["fileCount"], "total_bytes": result["totalBytes"]})
        if not offered and result["ok"]:
            # Don't describe the completed transfer as rolled back.
            result.update(ok=False, outcome="failed", first_missing_signal=nullable_signal(_UNAVAILABLE),
                          error="hyalos-deed-unavailable")
    return result


def main(argv=None):
    try:
        request = read_fields("dryRun", max_input_bytes=65536)
        source = request.value.get("payload") if request.envelope else None
        dry_run = request.payload.get("dryRun", False)
        if type(dry_run) is not bool or (source is not None and not isinstance(source, dict)):
            raise ValueError("invalid request")
    except (ValueError, RecursionError):
        result = _result("refused", _UNAVAILABLE)
    else:
        try:
            result = _run(dry_run)
        except (OSError, ValueError, RecursionError, _folders._home.FolderError):
            result = _result("refused", _UNAVAILABLE)
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
