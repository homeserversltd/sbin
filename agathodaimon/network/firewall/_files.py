"""Firewall command execution and owned-file staging and replacement."""
from __future__ import annotations

import errno
import hashlib
import os
import re
import secrets
import stat
import subprocess
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence, cast

from agathodaimon._nidus import unit
from agathodaimon._nidus.lock import held_dir
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.write import atomic_replace_at

from ._policy import FirewallRefused

CHECKCONF = Path("/usr/sbin/unbound-checkconf")
NFT = Path("/usr/sbin/nft")
UNBOUND_CONTROL = Path("/usr/sbin/unbound-control")
MAX_FILE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 131072
NEW_FILE_MODE = 0o644


class FileInstallFailure(FirewallRefused):
    def __init__(self, signal: str, installed: "FileImage"):
        super().__init__(signal)
        self.installed = installed


@dataclass(frozen=True)
class FileImage:
    exists: bool
    data: bytes
    metadata: os.stat_result | None
    identity: tuple[int, int] | None
    posture: tuple[int, int, int, int, int] | None
    digest: str | None
    xattrs: tuple[tuple[str, bytes], ...]


def _unbound_view_missing(output: Any, view: str) -> bool:
    message = f"no view with name: {view}"
    return isinstance(output, str) and output in {message, message + "\n"}


def _run(argv: list[str]) -> tuple[bool, str, str]:
    try:
        result = nidus_run(argv, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False, "", "firewall-command-unavailable"
    is_view_query = len(argv) == 3 and argv[:2] == [str(UNBOUND_CONTROL), "view_list_local_zones"]
    if is_view_query and _unbound_view_missing(result.stdout, argv[2]):
        return False, result.stdout, "firewall-unbound-live-view-missing"
    if result.returncode == 0:
        return True, result.stdout, "none"
    detail = result.stderr.lower()
    is_nft_table_query = argv[:5] == [str(NFT), "-j", "list", "table", "inet"]
    if is_nft_table_query and "no such file or directory" in detail:
        return False, result.stdout, "not-found"
    missing_view = re.search(
        r"(?:\b(?:unknown|missing|absent)\s+view\b|\bview\b[^\n]*(?:not\s+found|does\s+not\s+exist|unknown|missing|absent)|\b(?:no\s+such|not\s+found)\b[^\n]*\bview\b)",
        detail,
    )
    if is_view_query and missing_view:
        return False, result.stdout, "firewall-unbound-live-view-missing"
    return False, result.stdout, "firewall-command-refused"


def _validate_unbound(path: Path, runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[bool, str]:
    ok, _output, error = runner([str(CHECKCONF), str(path)])
    return ok, error


def _reload_unbound(runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[bool, str, str]:
    # The shared unit dispatcher passes the injected runner's result through.
    return cast(tuple[bool, str, str], unit.reload("unbound", runner=cast(unit.CommandRunner, runner)))


def _validate_nft(path: Path, runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[bool, str]:
    ok, _output, error = runner([str(NFT), "-c", "-f", str(path)])
    return ok, error


def _open_directory(path: Path) -> int:
    if not path.is_absolute() or any(part in {".", ".."} for part in path.parts):
        raise FirewallRefused("firewall-path-invalid")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _ensure_nft_parent(nft_path: Path, policy_path: Path) -> None:
    parent = nft_path.parent
    try:
        fd = _open_directory(parent)
    except FileNotFoundError:
        if parent == policy_path.parent:
            raise
        ancestor_fd = _open_directory(parent.parent)
        try:
            os.mkdir(parent.name, 0o755, dir_fd=ancestor_fd)
            fd = _open_directory(parent)
            try:
                if os.geteuid() == 0:
                    os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o755)
            finally:
                os.close(fd)
        finally:
            os.close(ancestor_fd)
    else:
        os.close(fd)


@contextmanager
def _lock_parents(paths: Sequence[Path]) -> Iterator[dict[str, int]]:
    with ExitStack() as stack:
        result: dict[str, int] = {}
        for parent in sorted({str(path.parent) for path in paths}):
            directory = Path(parent)
            if not directory.is_absolute() or ".." in directory.parts:
                raise FirewallRefused("firewall-path-invalid")
            anchor = _open_directory(directory.parent)
            stack.callback(os.close, anchor)
            # Preserve the no-follow walk for every ancestor. Nidus opens the
            # last component relative to the pinned ancestor and locks it.
            seat = Path(f"/proc/self/fd/{anchor}") / directory.name if directory.name else directory
            result[parent] = stack.enter_context(held_dir(f"firewall-parent:{parent}", path=seat))
        yield result


def _file_xattrs(fd: int) -> tuple[tuple[str, bytes], ...]:
    try:
        names = os.listxattr(fd)
        return tuple(sorted((name, os.getxattr(fd, name)) for name in names))
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            return ()
        raise FirewallRefused("firewall-file-metadata-readback-failed") from exc


def _snapshot(path: Path, parent_fd: int) -> FileImage:
    name = path.name
    try:
        before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return FileImage(False, b"", None, None, None, None, ())
    except OSError as exc:
        raise FirewallRefused("firewall-file-readback-failed") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise FirewallRefused("firewall-file-not-regular")
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
    except OSError as exc:
        raise FirewallRefused("firewall-file-open-refused") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or (metadata.st_dev, metadata.st_ino) != (before.st_dev, before.st_ino):
            raise FirewallRefused("firewall-file-identity-changed")
        if metadata.st_size > MAX_FILE_BYTES:
            raise FirewallRefused("firewall-file-too-large")
        blocks: list[bytes] = []
        total = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            if total > MAX_FILE_BYTES:
                raise FirewallRefused("firewall-file-too-large")
            blocks.append(block)
        data = b"".join(blocks)
        xattrs = _file_xattrs(fd)
        final_fd = os.fstat(fd)
        after = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        before_posture = (metadata.st_mode, metadata.st_uid, metadata.st_gid, metadata.st_size, metadata.st_mtime_ns)
        after_posture = (final_fd.st_mode, final_fd.st_uid, final_fd.st_gid, final_fd.st_size, final_fd.st_mtime_ns)
        if ((after.st_dev, after.st_ino) != (metadata.st_dev, metadata.st_ino)
                or (final_fd.st_dev, final_fd.st_ino) != (metadata.st_dev, metadata.st_ino)
                or stat.S_ISLNK(after.st_mode) or before_posture != after_posture
                or len(data) != final_fd.st_size):
            raise FirewallRefused("firewall-file-identity-changed")
        posture = before_posture
        return FileImage(True, data, metadata, (metadata.st_dev, metadata.st_ino), posture,
                         hashlib.sha256(data).hexdigest(), xattrs)
    finally:
        os.close(fd)


def _same_snapshot(left: FileImage, right: FileImage, *, semantic: bool = False) -> bool:
    if left.exists != right.exists:
        return False
    if not left.exists:
        return True
    if left.digest != right.digest or left.posture != right.posture or left.xattrs != right.xattrs:
        return False
    return semantic or left.identity == right.identity


def _create_temp(path: Path, parent_fd: int, payload: bytes, metadata: os.stat_result | None,
                 xattrs: tuple[tuple[str, bytes], ...]) -> str:
    if len(payload) > MAX_FILE_BYTES:
        raise FirewallRefused("firewall-file-too-large")
    for _attempt in range(10):
        name = f".{path.name}.firewall-{secrets.token_hex(8)}"
        try:
            reservation = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                                  dir_fd=parent_fd)
            break
        except FileExistsError:
            continue
    else:
        raise FirewallRefused("firewall-temp-create-refused")
    try:
        os.close(reservation)
        atomic_replace_at(parent_fd, name, payload, 0o600, prefix=f".{path.name}.firewall-")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            current = os.fstat(fd)
            if (not stat.S_ISREG(current.st_mode) or stat.S_IMODE(current.st_mode) != 0o600
                    or current.st_uid != os.geteuid() or current.st_nlink != 1):
                raise FirewallRefused("firewall-temp-create-refused")
            if current.st_size != len(payload):
                raise OSError("firewall-file-short-write")
            if metadata is not None:
                if (current.st_uid, current.st_gid) != (metadata.st_uid, metadata.st_gid):
                    os.fchown(fd, metadata.st_uid, metadata.st_gid)
                os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
                for key, value in xattrs:
                    os.setxattr(fd, key, value)
                os.utime(fd, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
            else:
                os.fchmod(fd, NEW_FILE_MODE)
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(name, dir_fd=parent_fd)
        raise
    return name


def _temp_path(path: Path, temp_name: str) -> Path:
    return path.parent / temp_name


def _stage_validate(path: Path, parent_fd: int, payload: bytes, source: FileImage,
                    validator: Callable[[Path], tuple[bool, str]]) -> tuple[bool, str]:
    temporary = _create_temp(path, parent_fd, payload, source.metadata, source.xattrs)
    staged_path = _temp_path(path, temporary)
    try:
        return validator(staged_path)
    finally:
        os.unlink(temporary, dir_fd=parent_fd)


def _fsync_parent(parent_fd: int) -> None:
    os.fsync(parent_fd)


def _place_existing_inode(parent_fd: int, stage: str, name: str, *, replace: bool) -> None:
    # Nidus synced the bytes in the stage. Move that exact inode after the CAS
    # check so its xattrs, timestamp and identity all arrive with the content.
    if replace:
        os.rename(stage, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    else:
        os.link(stage, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)


def _install(path: Path, parent_fd: int, payload: bytes | None, source: FileImage) -> FileImage:
    current = _snapshot(path, parent_fd)
    if not _same_snapshot(current, source):
        raise FirewallRefused("firewall-file-cas-conflict")
    if payload is None:
        if not source.exists:
            return source
        if not _same_snapshot(_snapshot(path, parent_fd), source):
            raise FirewallRefused("firewall-file-cas-conflict")
        absent = FileImage(False, b"", None, None, None, None, ())
        os.unlink(path.name, dir_fd=parent_fd)
        try:
            _fsync_parent(parent_fd)
        except OSError as exc:
            raise FileInstallFailure("firewall-file-delete-fsync-failed", absent) from exc
        if _snapshot(path, parent_fd).exists:
            raise FileInstallFailure("firewall-file-delete-readback-failed", absent)
        return absent
    temporary = _create_temp(path, parent_fd, payload, source.metadata, source.xattrs)
    staged_image: FileImage | None = None
    renamed = False
    try:
        staged_image = _snapshot(Path(temporary), parent_fd)
        if not _same_snapshot(_snapshot(path, parent_fd), source):
            raise FirewallRefused("firewall-file-cas-conflict")
        _place_existing_inode(parent_fd, temporary, path.name, replace=source.exists)
        renamed = True
        if not source.exists:
            os.unlink(temporary, dir_fd=parent_fd)
        _fsync_parent(parent_fd)
        installed = _snapshot(path, parent_fd)
        if (not installed.exists or installed.digest != hashlib.sha256(payload).hexdigest()
                or installed.xattrs != staged_image.xattrs or installed.identity != staged_image.identity):
            raise FileInstallFailure("firewall-file-install-readback-failed", staged_image)
        return installed
    except FileInstallFailure:
        raise
    except Exception as exc:
        if renamed and staged_image is not None:
            raise FileInstallFailure("firewall-file-install-readback-failed", staged_image) from exc
        raise
    finally:
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass


def _restore(path: Path, parent_fd: int, source: FileImage, installed: FileImage) -> str:
    current = _snapshot(path, parent_fd)
    if not _same_snapshot(current, installed):
        return "refused-identity-content-metadata-changed"
    if not source.exists:
        try:
            os.unlink(path.name, dir_fd=parent_fd)
            _fsync_parent(parent_fd)
        except OSError:
            return "failed"
        return "restored" if not _snapshot(path, parent_fd).exists else "restore-readback-failed"
    assert source.metadata is not None
    temporary = _create_temp(path, parent_fd, source.data, source.metadata, source.xattrs)
    try:
        if not _same_snapshot(_snapshot(path, parent_fd), installed):
            return "refused-identity-content-metadata-changed"
        _place_existing_inode(parent_fd, temporary, path.name, replace=current.exists)
        if not current.exists:
            os.unlink(temporary, dir_fd=parent_fd)
        _fsync_parent(parent_fd)
        restored = _snapshot(path, parent_fd)
        if not _same_snapshot(restored, source, semantic=True):
            return "restore-readback-failed"
        return "restored"
    except Exception:
        return "failed"
    finally:
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
