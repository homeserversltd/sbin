"""One in-memory compensation walk for file-editing stops.

Each edit is a mapping with path, candidate (bytes or None), and optional
mode and owner (user, group). Callbacks either return normally or raise.
Only per-file renames are atomic; this is not a crash-atomic transaction.
"""
from __future__ import annotations

import grp
import hashlib
import os
import pwd
import secrets
import stat
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Any, Callable


from agathodaimon._nidus.receipt_fields import nullable_signal
class WriteError(RuntimeError):
    def __init__(self, cause: Exception, parts: dict[str, Any], restore_errors: list[Exception]):
        self.cause = cause
        self.parts = parts
        self.restore_errors = restore_errors
        message = str(cause)
        if restore_errors:
            message += "; restore failed: " + "; ".join(map(str, restore_errors))
        super().__init__(message)


def _digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def rename(src: str | Path, dst: str | Path) -> None:
    os.replace(src, dst)


def rename_at(src_dir_fd: int, src: str, dst_dir_fd: int, dst: str) -> None:
    """Rename single filenames relative to already-open directories."""
    for name in (src, dst):
        if not name or name in (".", "..") or "/" in name or "\x00" in name:
            raise ValueError("name must be a single filename")
    os.replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)


def atomic_replace(
    path: Path,
    data: bytes,
    mode: int,
    owner: tuple[int, int] | None = None,
    *,
    prefix: str | None = None,
    fsync_dir: bool = False,
) -> None:
    """Replace a file with synced bytes, optionally syncing its parent too."""
    fd, name = tempfile.mkstemp(prefix=prefix or f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if owner is not None:
                info = os.fstat(fd)
                if (info.st_uid, info.st_gid) != owner:
                    os.fchown(fd, *owner)
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(name, path)
        name = None  # The rename consumed the temporary name.
        if fsync_dir:
            dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        if name is not None:
            Path(name).unlink(missing_ok=True)


def atomic_replace_at(
    dir_fd: int,
    name: str,
    data: bytes,
    mode: int,
    owner: tuple[int, int] | None = None,
    *,
    prefix: str | None = None,
    fsync_dir: bool = False,
    before_replace: Callable[[int, str], None] | None = None,
) -> None:
    """Replace a basename in an already-open directory without resolving its path."""
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise ValueError("name must be a single filename")
    temp_prefix = prefix or ".nidus-"
    if "/" in temp_prefix or "\x00" in temp_prefix:
        raise ValueError("prefix must not contain a slash or NUL")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    while True:
        tmp_name = f"{temp_prefix}{secrets.token_hex(16)}"
        if tmp_name == name:
            continue
        try:
            fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
        except FileExistsError:
            continue
        break

    try:
        try:
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                if owner is not None:
                    info = os.fstat(fd)
                    if (info.st_uid, info.st_gid) != owner:
                        os.fchown(fd, *owner)
                os.fchmod(fd, mode)
                os.fsync(fd)
        finally:
            os.close(fd)
        if before_replace is not None:
            before_replace(dir_fd, tmp_name)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(tmp_name, dir_fd=dir_fd)
        raise
    if fsync_dir:
        os.fsync(dir_fd)


def _put(path: Path, data: bytes | None, mode: int, owner: tuple[int, int] | None, on_changed=None) -> None:
    if data is None:
        path.unlink(missing_ok=True)
        if on_changed is not None:
            on_changed()
        return
    atomic_replace(path, data, mode, owner)
    if on_changed is not None:
        on_changed()


def write(edits, *, check=None, verify=None, reload=None, readback=None):
    """Validate, replace, verify, reload and observe, compensating on fault."""
    snapshots = []
    paths = set()
    steps = []
    parts = {"observed": [], "could_change_to": [],
             "attempt": {"attempted": False, "steps": steps},
             "final_receipt": {"ok": False, "first_missing_signal": None},
             "changed": False}
    phase = "observe"
    touched = False
    try:
        for edit in edits:
            path = Path(edit["path"])
            if path in paths:
                raise ValueError("duplicate target")
            paths.add(path)
            candidate = edit["candidate"]
            if candidate is not None and not isinstance(candidate, bytes):
                raise TypeError("candidate must be bytes or None")
            try:
                st = path.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("target is not a regular file")
                before = path.read_bytes()
                old_mode, old_owner = stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
            except FileNotFoundError:
                before, old_mode, old_owner = None, 0o644, None
            owner = edit.get("owner")
            desired_owner = (pwd.getpwnam(owner[0]).pw_uid, grp.getgrnam(owner[1]).gr_gid) if owner else None
            snapshots.append((path, candidate, before, old_mode, old_owner, edit.get("mode", old_mode), desired_owner))
            parts["observed"].append({"path": str(path), "before": _digest(before), "after": _digest(before)})
            parts["could_change_to"].append(str(path))
        replacements = [
            (path, candidate, mode, owner)
            for path, candidate, before, old_mode, old_owner, mode, owner in snapshots
            if candidate != before or (
                candidate is not None
                and (mode != old_mode or (owner is not None and owner != old_owner))
            )
        ]
        changed = bool(replacements)
        parts["changed"] = changed
        parts["attempt"]["attempted"] = changed

        def run(name, callback):
            nonlocal phase
            if callback is None:
                return
            phase = name
            row = {"step": name, "outcome": "failed"}
            steps.append(row)
            callback()
            row["outcome"] = "ok"

        def mark_touched():
            nonlocal touched
            touched = True

        run("check", check)
        if changed:
            for path, candidate, mode, owner in replacements:
                phase = "replace"
                row = {"step": "replace", "path": str(path), "outcome": "failed"}
                steps.append(row)
                _put(path, candidate, mode, owner, on_changed=mark_touched)
                for observed in parts["observed"]:
                    if observed["path"] == str(path):
                        observed["after"] = _digest(candidate)
                        break
                row["outcome"] = "ok"
            run("verify", verify)
            run("reload", reload)
        run("readback", readback)
        parts["final_receipt"] = {"ok": True, "first_missing_signal": None}
        return parts
    except Exception as exc:
        errors = []
        if touched:
            for path, _candidate, before, mode, owner, *_ in snapshots:
                row = {"step": "restore", "path": str(path), "outcome": "failed"}
                steps.append(row)
                try:
                    _put(path, before, mode, owner)
                    for observed in parts["observed"]:
                        if observed["path"] == str(path):
                            observed["after"] = _digest(before)
                            break
                    row["outcome"] = "ok"
                except Exception as restore_error:
                    row["error_type"] = type(restore_error).__name__
                    errors.append(restore_error)
            if reload is not None:
                row = {"step": "reload-again", "outcome": "failed"}
                steps.append(row)
                try:
                    reload()
                    row["outcome"] = "ok"
                except Exception as reload_error:
                    errors.append(reload_error)
        parts["final_receipt"] = {"ok": False, "first_missing_signal": nullable_signal(phase + "-failed")}
        raise WriteError(exc, parts, errors) from exc
