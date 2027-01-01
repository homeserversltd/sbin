"""Receive a paired box's additive rsync stream into its own NAS directory."""
from contextlib import contextmanager
from importlib import import_module
import json
import os
from pathlib import Path
import re
import select
import shlex
import stat
import sys
import time
from typing import NoReturn

from agathodaimon._nidus.lock import acquire_fd
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.receipt_fields import nullable_signal

_home = import_module("agathodaimon.storage.backup.local-folders.list.index")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_MAC = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
# Only the archive subset produced by push, with optional dry-run. In server
# mode the suffix on -e describes rsync protocol compatibility, not a shell.
_SERVER_FLAGS = re.compile(r"-n?ltprRxe\.[a-zA-Z0-9]{1,32}")
_FAILED = "box-sync-receive-failed"
_NAS = "box-sync-nas-unavailable"


class Refusal(Exception):
    pass


@contextmanager
def _receive_lock(root):
    with _home.open_directory(root / "run/lock") as parent:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open("box-sync-receive.lock", flags, 0o600, dir_fd=parent)
        try:
            current = os.fstat(fd)
            if not stat.S_ISREG(current.st_mode) or current.st_uid != os.geteuid() or current.st_nlink != 1:
                raise Refusal(_FAILED)
            acquire_fd(fd, blocking=False)
            yield fd
        finally:
            os.close(fd)


def _check_mount(nas, box, nas_fd, scratch):
    # mountinfo also identifies bind mounts, which ismount/st_dev alone miss.
    with open(f"/proc/self/fdinfo/{nas_fd}", encoding="ascii") as info:
        mount_id = next((row.split()[1] for row in info if row.startswith("mnt_id:")), None)
    mounted = False
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
        for row in mounts:
            fields = row.split()
            if len(fields) < 5:
                continue
            path = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4]))
            if path == nas and fields[0] == mount_id:
                mounted = True
            if path == nas / "boxes" or path.is_relative_to(box):
                raise Refusal(_NAS)
    if not scratch and not mounted:
        raise Refusal(_NAS)


def _framed_command():
    frame = bytearray()
    deadline = time.monotonic() + 30
    while len(frame) <= 4096:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([0], [], [], remaining)[0]:
            break
        byte = os.read(0, 1)  # Never buffer bytes of the rsync protocol itself.
        if byte == b"\n":
            if b"\0" in frame or b"\r" in frame:
                break
            words = shlex.split(frame.decode("utf-8"))
            for word in words:
                option = word.split("=", 1)[0]
                if option == "--delete" or option.startswith("--delete-") or option in {"--remove-source-files", "--remove-sent-files", "--sender"}:
                    raise Refusal("box-sync-delete-refused")
            if (len(words) == 7 and words[:2] == ["rsync", "--server"]
                    and _SERVER_FLAGS.fullmatch(words[2])
                    and set(words[3:5]) == {"--timeout=600", "--stats"}
                    and words[5:] == [".", "/"]):
                return words[2]
            break
        if not byte:
            break
        frame.extend(byte)
    raise Refusal(_FAILED)


@contextmanager
def _destination(nas_fd, mac, dry_run):
    """Walk only our fixed components, pinning each directory without links."""
    components = ("boxes", mac)
    fd = os.dup(nas_fd)
    try:
        device = os.fstat(nas_fd).st_dev
        for i, name in enumerate(components):
            try:
                child = os.open(name, _DIR, dir_fd=fd)
            except FileNotFoundError:
                if dry_run:
                    # With -n, rsync can plan against a not-yet-created slot.
                    yield fd, "/".join(components[i:]) + "/"
                    return
                try:
                    os.mkdir(name, 0o755 if i == 0 else 0o700, dir_fd=fd)
                except FileExistsError:
                    pass  # Still subject to the guarded directory open.
                child = os.open(name, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            if os.fstat(fd).st_dev != device:
                raise Refusal(_NAS)
        yield fd, "./"
    finally:
        os.close(fd)


def _exec_receiver(fd, lock, compact, destination) -> NoReturn:
    os.fchdir(fd)
    os.set_inheritable(lock, True)
    argv = ["/usr/bin/rsync", "--server", compact, "--timeout=600", "--stats",
            "--safe-links", "--chmod=ugo-s"]
    if compact.startswith("-n"):
        argv.append("--mkpath")
    argv.extend((".", destination))
    # The bridge only gets fixed, named framing/setup refusals on stderr.
    saved = os.dup(2)
    try:
        null = os.open("/dev/null", os.O_WRONLY | os.O_CLOEXEC)
        try:
            os.dup2(null, 2)
        finally:
            os.close(null)
        os.execve(argv[0], argv, {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    finally:
        os.dup2(saved, 2)
        os.close(saved)


def main():
    try:
        mac = os.environ.get("CADUCEUS_BOX_SYNC_MAC", "")
        if not _MAC.fullmatch(mac):
            raise Refusal("box-sync-peer-unknown")
        root = runtime_root()
        scratch = root != Path("/")
        if not scratch and os.geteuid() != 0:
            raise Refusal(_FAILED)
        mac = mac.lower().replace(":", "-")
        nas = root / "mnt/nas"
        with _receive_lock(root) as lock:
            with _home.open_directory(nas) as nas_fd:
                _check_mount(nas, nas / "boxes" / mac, nas_fd, scratch)
                compact = _framed_command()
                with _destination(nas_fd, mac, compact.startswith("-n")) as (fd, destination):
                    _exec_receiver(fd, lock, compact, destination)
    except Refusal as exc:
        signal = str(exc)
    except (OSError, _home.FolderError):
        signal = _NAS
    except (ValueError, RuntimeError):
        signal = _FAILED
    print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(signal)}, separators=(",", ":")),
          file=sys.stderr, flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
