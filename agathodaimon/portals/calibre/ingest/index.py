"""Ingest the top-level uploads into the local Calibre library."""
from __future__ import annotations

import ctypes
import errno
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
from subprocess import TimeoutExpired
import time

from agathodaimon import _deed, _envelope
from agathodaimon._nidus.refusal import Refusal
from agathodaimon._nidus.run import run
from agathodaimon._nidus.receipt_fields import nullable_signal


DEFAULT_LIBRARY = "/mnt/nas/books"
DEFAULT_UPLOAD = DEFAULT_LIBRARY + "/upload"
DEFAULT_EXTENSIONS = ["pdf", "epub", "mobi", "azw", "azw3"]
FIELDS = ("uploadDir", "libraryPath", "extensions")
COUNTS = ("added", "duplicates", "failed", "skipped")
FAILED = "calibre-ingest-failed"
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
SETPRIV = "/usr/bin/setpriv"
RENAME_NOREPLACE = 1


def _path(value):
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("invalid path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid path")
    os.fsencode(path)  # Refuse JSON strings that cannot name a local file.
    return path


def _request():
    request = _envelope.read(known_fields=FIELDS, max_input_bytes=65536)
    raw_payload = request.value.get("payload") if request.envelope else None
    if raw_payload is not None and not isinstance(raw_payload, dict):
        raise ValueError("invalid payload")
    payload = request.payload
    upload = _path(payload.get("uploadDir", DEFAULT_UPLOAD))
    library = _path(payload.get("libraryPath", DEFAULT_LIBRARY))
    extensions = payload.get("extensions", DEFAULT_EXTENSIONS)
    if not isinstance(extensions, list) or any(
        not isinstance(ext, str) or not ext or ext.lower() != ext
        or any(char in ext for char in ".\\/\0") for ext in extensions
    ):
        raise ValueError("invalid extensions")
    return upload, library, frozenset(extensions)


def _books(upload_fd, extensions, result):
    books = []
    with os.scandir(upload_fd) as entries:
        for entry in sorted(entries, key=lambda item: item.name):
            if entry.name.startswith("."):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if Path(entry.name).suffix[1:].lower() in extensions:
                books.append((entry.name, info))
            else:
                result["skipped"] += 1
    return books


def _calibredb():
    root = os.geteuid() == 0
    binary = shutil.which("calibredb", path=SYSTEM_PATH if root else None)
    if binary is None:
        raise Refusal("calibre-ingest-calibredb-unavailable")
    command, account, env = [os.path.abspath(binary)], None, os.environ.copy()
    if root:
        try:
            account = pwd.getpwnam("calibre")
        except KeyError:
            raise Refusal("calibre-ingest-user-missing") from None
        if not account.pw_uid or not account.pw_gid:
            raise Refusal("calibre-ingest-user-missing")
        command[:0] = [SETPRIV, f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
                       "--clear-groups", "--no-new-privs", "--"]
        env = {"PATH": SYSTEM_PATH, "HOME": account.pw_dir, "TMPDIR": "/tmp",
               "USER": "calibre", "LOGNAME": "calibre", "LC_ALL": "C.UTF-8"}
    # Duplicate reporting is localized by Calibre's own preference.
    env["CALIBRE_OVERRIDE_LANG"] = "en"
    return command, account, env


def _add(command, env, path, library):
    try:
        # Stay in the crossing's process group so PID 2 can cancel the add.
        child = run([*command, "add", str(path), f"--library-path={library}"],
                    env=env, input=b"", text=False, timeout=120)
    except TimeoutExpired:
        return "failed"
    if child.returncode:
        # A refusal by the privilege launcher is not a corrupt upload.
        if command[0] == SETPRIV and child.returncode in (126, 127) and child.stderr.startswith(b"setpriv:"):
            raise Refusal(FAILED)
        return "failed"
    output = (child.stdout + b"\n" + child.stderr).lower()
    return "duplicates" if b"already exist" in output and b"added book ids:" not in output else "added"


def _require_current(upload_fd, path, info):
    current = os.stat(path.name, dir_fd=upload_fd, follow_symlinks=False)
    if (not os.path.samestat(info, current) or current.st_ctime_ns != info.st_ctime_ns
            or not os.path.samestat(current, path.lstat())):
        raise OSError(errno.ESTALE, "upload changed during ingest")


def _quarantine(upload_fd, name, info, account, quarantined):
    try:
        os.mkdir(".failed", mode=0o700, dir_fd=upload_fd)
        created = True
    except FileExistsError:
        created = False

    failed_fd = os.open(".failed", DIRECTORY, dir_fd=upload_fd)
    try:
        if created and account is not None:
            os.fchown(failed_fd, account.pw_uid, account.pw_gid)
        # Atomic move without replacing any existing entry. Never fall back
        # to copying, or to a check-then-rename that could clobber a peer.
        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        if rename is None:
            raise OSError(errno.ENOSYS, "renameat2 unavailable")
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        source = os.fsencode(name)
        destination = name
        limit = os.fpathconf(failed_fd, "PC_NAME_MAX")
        path = Path(name)
        number = 0
        while rename(upload_fd, source, failed_fd, os.fsencode(destination), RENAME_NOREPLACE) != 0:
            error = ctypes.get_errno()
            if error != errno.EEXIST:
                raise OSError(error, os.strerror(error))
            number += 1
            tail = f"-{number}{path.suffix}"
            if limit > 0 and len(os.fsencode(tail)) >= limit:
                tail = f"-{number}"
            stem = path.stem
            while stem and limit > 0 and len(os.fsencode(stem + tail)) > limit:
                stem = stem[:-1]
            destination = stem + tail
        quarantined.append(destination)

        if account is not None:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(destination, flags, dir_fd=failed_fd)
            try:
                if not os.path.samestat(info, os.fstat(fd)):
                    raise OSError(errno.ESTALE, "quarantined upload changed")
                os.fchown(fd, account.pw_uid, account.pw_gid)
            finally:
                os.close(fd)
    finally:
        os.close(failed_fd)


def _ingest(upload, library, extensions, result):
    try:
        library_is_dir = stat.S_ISDIR(library.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        library_is_dir = False
    if not library_is_dir:
        raise Refusal("calibre-ingest-library-missing")

    try:
        upload_fd = os.open(upload, DIRECTORY)
    except FileNotFoundError:
        return
    try:
        books = _books(upload_fd, extensions, result)
        if not books:
            return
        command, account, env = _calibredb()
        for name, info in books:
            path = upload / name
            _require_current(upload_fd, path, info)
            outcome = _add(command, env, path, library)
            result[outcome] += 1
            _require_current(upload_fd, path, info)
            if outcome == "failed":
                _quarantine(upload_fd, name, info, account, result["quarantined"])
            else:
                os.unlink(name, dir_fd=upload_fd)
    finally:
        os.close(upload_fd)


def main(argv=None):
    del argv
    started = time.monotonic()
    result = {"ok": True, **dict.fromkeys(COUNTS, 0), "quarantined": [], "first_missing_signal": None}
    try:
        upload, library, extensions = _request()
    except (ValueError, RecursionError):
        result.update(ok=False, first_missing_signal="calibre-ingest-request-invalid")
    else:
        try:
            _ingest(upload, library, extensions, result)
        except Refusal as exc:
            result.update(ok=False, first_missing_signal=nullable_signal(exc.signal))
        except OSError:
            result.update(ok=False, first_missing_signal=nullable_signal(FAILED))

    if any(result[key] for key in ("added", "duplicates", "failed")):
        _deed.send("sbin", "calibre-ingest", result["ok"], signal=result["first_missing_signal"],
                   duration_ms=int((time.monotonic() - started) * 1000),
                   counts={key: result[key] for key in COUNTS})
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
