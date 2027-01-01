"""Private, root-only handoff from Keyman exchange files into mutable memory."""
from __future__ import annotations

import errno
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from agathodaimon._nidus.run import run as nidus_run

KEYMAN = "/vault/keyman/keyman"
SERVICE_NAMES = frozenset({"nas", "nas_backup", "service_suite"})
# Keep the ordinary credential namespace lowercase. The product Restic seat
# is deliberately outside the bucket-derived namespace.
CREDENTIAL_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
BACKBLAZE_RESTIC_KEY = "BACKBLAZE_RESTIC_KEY"
MAX_KEY_FILE_BYTES = 1024 * 1024
MAX_EXCHANGE_BYTES = 64 * 1024
EXPORT_TIMEOUT_SECONDS = 10

NON_ROOT = "non-root"
UNINITIALIZED_SYSTEM = "uninitialized-system"
MISSING_KEY = "missing-key"
MALFORMED_KEY_FILE = "malformed-key-file"
PREFLIGHT_UNOBSERVABLE = "preflight-unobservable"
SERVICE_NAME_INVALID = "service-name-invalid"
EXCHANGE_ARTIFACT_MALFORMED = "exchange-artifact-malformed"
EXCHANGE_ARTIFACT_RACED = "exchange-artifact-raced"
EXPORT_FAILED = "export-failed"
EXPORT_TIMEOUT = "export-timeout"
EXPORT_LOCK_TIMEOUT = "keyman-export-lock-timeout"
EXPORT_UNAVAILABLE = "export-unavailable"
SCRATCH_CONTEXT_INVALID = "scratch-context-invalid"


class KeymanExportError(Exception):
    """A static, non-secret refusal signal from the private export membrane."""

    def __init__(self, signal: str, return_code: int | None = None):
        self.signal = signal
        self.return_code = return_code
        super().__init__(signal)


@dataclass(frozen=True)
class _Layout:
    keyman: str
    keys_dir: str
    skeleton_dir: str
    exchange_dir: str
    child_root: str | None


def _refuse(signal: str, return_code: int | None = None) -> NoReturn:
    raise KeymanExportError(signal, return_code) from None


def _absolute(value: str | os.PathLike[str]) -> str:
    text = os.fspath(value)
    if not isinstance(text, str) or not text or "\x00" in text or not os.path.isabs(text):
        _refuse(SCRATCH_CONTEXT_INVALID)
    return os.path.normpath(text)


def _layout(scratch_root: str | os.PathLike[str] | None,
            exporter: str | os.PathLike[str] | None) -> _Layout:
    if scratch_root is None and exporter is None:
        return _Layout(KEYMAN, "/vault/.keys", "/root/key", "/mnt/keyexchange", None)
    if scratch_root is None or exporter is None:
        _refuse(SCRATCH_CONTEXT_INVALID)
    root = _absolute(scratch_root)
    executable = _absolute(exporter)
    return _Layout(executable, os.path.join(root, "vault", ".keys"),
                   os.path.join(root, "root", "key"),
                   os.path.join(root, "mnt", "keyexchange"), root)


def _open_dir(path: str) -> int:
    parts = Path(path).parts
    if not Path(path).is_absolute() or any(part in {".", ".."} for part in parts):
        _refuse(PREFLIGHT_UNOBSERVABLE)
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        fd = os.open("/", flags)
        for component in parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except FileNotFoundError:
        if fd >= 0:
            os.close(fd)
        raise
    except OSError:
        if fd >= 0:
            os.close(fd)
        _refuse(PREFLIGHT_UNOBSERVABLE)


def _open_key_file(directory_fd: int, name: str) -> tuple[int, os.stat_result] | None:
    try:
        before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        _refuse(PREFLIGHT_UNOBSERVABLE)
    if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
            or before.st_size <= 0 or before.st_size > MAX_KEY_FILE_BYTES):
        _refuse(MALFORMED_KEY_FILE)
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd: int | None = None
    try:
        fd = os.open(name, flags, dir_fd=directory_fd)
        opened = os.fstat(fd)
        after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        if fd is not None:
            os.close(fd)
        _refuse(MALFORMED_KEY_FILE)
    except OSError as failure:
        if fd is not None:
            os.close(fd)
        if failure.errno == errno.ELOOP:
            _refuse(MALFORMED_KEY_FILE)
        _refuse(PREFLIGHT_UNOBSERVABLE)
    assert fd is not None
    if ((not stat.S_ISREG(opened.st_mode)) or opened.st_size <= 0
            or opened.st_size > MAX_KEY_FILE_BYTES
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)):
        os.close(fd)
        _refuse(MALFORMED_KEY_FILE)
    return fd, opened


def _same_path_inode(directory_fd: int, name: str, identity: os.stat_result) -> bool:
    try:
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except OSError:
        return False
    return (stat.S_ISREG(current.st_mode) and not stat.S_ISLNK(current.st_mode)
            and (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino))


def _dequote(value: bytes) -> bytes:
    value = value.strip()
    if value and value[0] in (ord("'"), ord('"')) and len(value) >= 2 and value[-1] == value[0]:
        value = value[1:-1]
    return value


def _parse_credential(record: bytearray, service_name: str,
                      username_out: bytearray | None = None) -> bytearray:
    if not record or 0 in record:
        _refuse(EXCHANGE_ARTIFACT_MALFORMED)
    fields: dict[bytes, tuple[int, int]] = {}
    cursor = 0
    length = len(record)
    while cursor < length:
        newline = record.find(b"\n", cursor)
        line_end = length if newline < 0 else newline
        if line_end > cursor and record[line_end - 1] == 13:
            line_end -= 1
        if line_end == cursor or record.find(b"\r", cursor, line_end) >= 0:
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
        separator = record.find(b"=", cursor, line_end)
        if separator <= cursor:
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
        field = bytes(record[cursor:separator])
        if field not in {b"service", b"username", b"password"} or field in fields:
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
        fields[field] = (separator + 1, line_end)
        if newline < 0:
            cursor = length
        else:
            cursor = newline + 1
    if not {b"username", b"password"}.issubset(fields):
        _refuse(EXCHANGE_ARTIFACT_MALFORMED)
    if b"service" in fields:
        service_start, service_end = fields[b"service"]
        expected_service = service_name.encode("ascii")
        if record[service_start:service_end] != expected_service:
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
    username_start, username_end = fields[b"username"]
    password_start, password_end = fields[b"password"]
    if username_start == username_end:
        _refuse(EXCHANGE_ARTIFACT_MALFORMED)
    password = _dequote(bytes(record[password_start:password_end]))
    if not password:
        _refuse(EXCHANGE_ARTIFACT_MALFORMED)
    if username_out is not None:
        username = _dequote(bytes(record[username_start:username_end]))
        if not username:
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
        username_out[:] = username
    return bytearray(password)


def _read_exchange(directory_fd: int, name: str, username_out: bytearray | None) -> bytearray:
    """Read a bounded, stable regular file without modifying Keyman's exchange."""
    record = bytearray()
    fd: int | None = None
    try:
        try:
            before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            _refuse(EXPORT_FAILED)
        except OSError:
            _refuse(PREFLIGHT_UNOBSERVABLE)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_size <= 0 or before.st_size > MAX_EXCHANGE_BYTES):
            _refuse(EXCHANGE_ARTIFACT_MALFORMED)
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(name, flags, dir_fd=directory_fd)
            opened = os.fstat(fd)
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                    or opened.st_uid != os.geteuid() or stat.S_IMODE(opened.st_mode) != 0o600
                    or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
                    or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)):
                _refuse(EXCHANGE_ARTIFACT_RACED)
            while len(record) <= MAX_EXCHANGE_BYTES:
                chunk = os.read(fd, min(16384, MAX_EXCHANGE_BYTES + 1 - len(record)))
                if not chunk:
                    break
                record.extend(chunk)
            after = os.fstat(fd)
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (len(record) > MAX_EXCHANGE_BYTES or after.st_size != len(record)
                    or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
                    or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                    or after.st_mtime_ns != opened.st_mtime_ns
                    or after.st_ctime_ns != opened.st_ctime_ns):
                _refuse(EXCHANGE_ARTIFACT_RACED)
        except OSError as error:
            if error.errno == errno.ELOOP:
                _refuse(EXCHANGE_ARTIFACT_MALFORMED)
            _refuse(EXCHANGE_ARTIFACT_RACED)
        return _parse_credential(record, name, username_out)
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            for index in range(len(record)):
                record[index] = 0


class ExportedKey(bytearray):
    """Mutable key bytes with secret-free lifecycle metadata."""

    def __new__(cls, value: bytes | bytearray = b"", *, exchange_reclaimed: bool = False):
        return super().__new__(cls)

    def __init__(self, value: bytes | bytearray = b"", *, exchange_reclaimed: bool = False):
        super().__init__(value)
        self.exchange_reclaimed = bool(exchange_reclaimed)


def _mount_rows() -> list[tuple[str, str, str]] | None:
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as stream:
            lines = stream.read().splitlines()
    except (OSError, UnicodeError):
        return None
    rows: list[tuple[str, str, str]] = []
    for line in lines:
        before, separator, after = line.partition(" - ")
        fields, tail = before.split(), after.split()
        if not separator or len(fields) < 6 or not tail or not fields[0].isdigit():
            return None
        target = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), fields[4])
        rows.append((fields[0], target, tail[0]))
    return rows if rows else None


def export_key(service_name: str, *,
               scratch_root: str | os.PathLike[str] | None = None,
               exporter: str | os.PathLike[str] | None = None) -> ExportedKey:
    """Export one named key into mutable memory through a per-call exchange."""
    if not isinstance(service_name, str) or service_name not in SERVICE_NAMES:
        _refuse(SERVICE_NAME_INVALID)
    return _export(service_name, scratch_root, exporter, None)


def export_credential(service_name: str, *,
                      scratch_root: str | os.PathLike[str] | None = None,
                      exporter: str | os.PathLike[str] | None = None,
                      record_deed: bool = True) -> tuple[ExportedKey, ExportedKey]:
    """Export one service's username and password through the same per-call exchange."""
    if not isinstance(service_name, str) or (
            service_name != BACKBLAZE_RESTIC_KEY and not CREDENTIAL_NAME.fullmatch(service_name)):
        _refuse(SERVICE_NAME_INVALID)
    username = ExportedKey()
    try:
        password = _export(service_name, scratch_root, exporter, username, record_deed=record_deed)
    except BaseException:
        for index in range(len(username)):
            username[index] = 0
        raise
    username.exchange_reclaimed = password.exchange_reclaimed
    return username, password


def _export(service_name: str, scratch_root: str | os.PathLike[str] | None,
            exporter: str | os.PathLike[str] | None, username_out: bytearray | None,
            *, record_deed: bool = True) -> ExportedKey:
    scratch_mode = scratch_root is not None or exporter is not None
    if not scratch_mode and os.geteuid() != 0:
        _refuse(NON_ROOT)
    layout = _layout(scratch_root, exporter)
    fds: list[int] = []
    parsed_material: bytearray | None = None
    completed = False
    try:
        try:
            skeleton_dir_fd = _open_dir(layout.skeleton_dir)
            fds.append(skeleton_dir_fd)
            keys_fd = _open_dir(layout.keys_dir)
            fds.append(keys_fd)
        except FileNotFoundError:
            _refuse(UNINITIALIZED_SYSTEM)
        skeleton = _open_key_file(skeleton_dir_fd, "skeleton.key")
        if skeleton is None:
            _refuse(UNINITIALIZED_SYSTEM)
        skeleton_fd, _ = skeleton
        fds.append(skeleton_fd)
        service = _open_key_file(keys_fd, "service_suite.key")
        if service is None:
            _refuse(UNINITIALIZED_SYSTEM)
        service_fd, _ = service
        fds.append(service_fd)
        if service_name == "service_suite":
            named_fd = service_fd
        else:
            named = _open_key_file(keys_fd, service_name + ".key")
            if named is None:
                _refuse(MISSING_KEY)
            named_fd, _ = named
            fds.append(named_fd)
        def preflight_intact() -> bool:
            try:
                return (_same_path_inode(skeleton_dir_fd, "skeleton.key", os.fstat(skeleton_fd))
                        and _same_path_inode(keys_fd, "service_suite.key", os.fstat(service_fd))
                        and _same_path_inode(keys_fd, service_name + ".key", os.fstat(named_fd)))
            except OSError:
                return False
        if not preflight_intact():
            _refuse(PREFLIGHT_UNOBSERVABLE)
        child_environment = os.environ.copy()
        child_environment.pop("KEYMAN_ROOT", None)
        if layout.child_root is not None:
            child_environment["KEYMAN_ROOT"] = layout.child_root
        try:
            from agathodaimon.lib.keyman_custody import call as custody_call
            argv = [layout.keyman, "export", service_name]
            options = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, env=child_environment,
                           timeout=EXPORT_TIMEOUT_SECONDS, check=False, text=False)
            # A query may read through the same Keyman command without
            # recording a staff deed; Keyman still owns the entire exchange.
            if record_deed:
                result = custody_call("export", nidus_run, argv, deed_target=service_name, **options)
            else:
                result = nidus_run(argv, **options)
        except subprocess.TimeoutExpired:
            _refuse(EXPORT_TIMEOUT)
        except OSError:
            _refuse(EXPORT_UNAVAILABLE)
        if not preflight_intact():
            _refuse(PREFLIGHT_UNOBSERVABLE)
        if result.returncode != 0:
            if result.returncode == 1:
                _refuse(MALFORMED_KEY_FILE, int(result.returncode))
            _refuse(EXPORT_FAILED, int(result.returncode))
        try:
            exchange_fd = _open_dir(layout.exchange_dir)
            fds.append(exchange_fd)
        except FileNotFoundError:
            _refuse(EXPORT_FAILED)
        parsed_material = _read_exchange(exchange_fd, service_name, username_out)
        result_secret = ExportedKey(parsed_material)
        completed = True
        return result_secret
    finally:
        if parsed_material is not None:
            for index in range(len(parsed_material)):
                parsed_material[index] = 0
        if not completed and username_out is not None:
            for index in range(len(username_out)):
                username_out[index] = 0
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass
