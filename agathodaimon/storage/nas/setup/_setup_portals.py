"""NAS portal directory and Calibre library seeding."""
from __future__ import annotations

import os
import posixpath
import pwd
import grp
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.run import run
from agathodaimon.storage.nas.runtime import command_argv, _device_identity, Refusal, runtime_path

from ._setup_permissions import (
    _open_directory_nofollow,
    _open_or_create_child,
    _permission_mount_guard,
    PORTAL_FOLDER_LAYOUT,
    _seat_change,
)
from ._setup_support import Interrupted, _record, _SAFE_NAME


def _portal_layout_actual(fd: int | None, path: str | None) -> dict[str, Any]:
    actual: dict[str, Any] = {
        "path": None, "owner": None, "group": None,
        "mode": None, "actualDevice": None, "uid": None, "gid": None,
    }
    if fd is None:
        return actual
    try:
        metadata = os.fstat(fd)
    except OSError:
        return actual
    try:
        owner = pwd.getpwuid(metadata.st_uid).pw_name
    except (KeyError, OSError):
        owner = None
    try:
        group = grp.getgrgid(metadata.st_gid).gr_name
    except (KeyError, OSError):
        group = None
    actual.update({
        "path": path, "owner": owner, "group": group,
        "mode": f"{stat.S_IMODE(metadata.st_mode):04o}",
        "actualDevice": metadata.st_dev, "uid": metadata.st_uid, "gid": metadata.st_gid,
    })
    return actual


def _seed_calibre_library(receipt: dict[str, Any], root_fd: int, mountpoint: str,
                          verify_mount: Callable[[], None]) -> None:
    step = "calibre-library-seed"
    name = "metadata.db"
    path = posixpath.join(mountpoint, "books", name)
    books_fd = None

    def skip(reason: str, *, present: bool = False) -> None:
        _record(receipt, step, True, path=path, skipped=True, present=present, reason=reason)

    try:
        try:
            books_fd = os.open("books", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        except FileNotFoundError:
            pass  # The layout may have skipped books because calibre is not installed.
        if books_fd is not None:
            books = os.fstat(books_fd)
            if books.st_dev != os.fstat(root_fd).st_dev:
                raise Refusal("agathodaimon-nas-path-escape", step)
            try:
                os.stat(name, dir_fd=books_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                skip("already-present", present=True)
                return

        system_path = "/usr/bin:/bin"
        search_path = system_path if runtime_root() == Path("/") else str(runtime_path("/bin"))
        binary = shutil.which("calibredb", path=search_path)
        if binary is None:
            skip("calibredb-absent")
            return
        try:
            uid = pwd.getpwnam("calibre").pw_uid
            gid = grp.getgrnam("calibre").gr_gid
        except KeyError:
            skip("calibre-user-or-group-absent")
            return
        if not uid or not gid:
            raise Refusal("agathodaimon-nas-calibre-identity-invalid", step)
        if books_fd is None:
            raise Refusal("agathodaimon-nas-calibre-books-absent", step)

        launcher = command_argv([binary])
        root = os.geteuid() == 0
        if root:
            launcher[:0] = [*command_argv(["/usr/bin/setpriv"]), f"--reuid={uid}", f"--regid={gid}",
                            "--clear-groups", "--no-new-privs", "--"]
        elif (os.geteuid(), os.getegid()) != (uid, gid):
            raise Refusal("agathodaimon-nas-calibre-identity-invalid", step)

        # Calibre creates auxiliary files even for `list`. Initialize a private
        # empty library, then publish only metadata.db without replacing an entry.
        with tempfile.TemporaryDirectory(prefix="nas-calibre-", dir=runtime_path("/tmp")) as staging:
            library = Path(staging, "books")
            library.mkdir(mode=0o700)
            if root:
                os.chown(library, uid, gid)
                os.chmod(staging, 0o711)  # Calibre can traverse, but cannot replace books.
            env = {"PATH": system_path, "HOME": str(library), "TMPDIR": str(library),
                   "CALIBRE_CONFIG_DIRECTORY": str(library / ".config"), "LC_ALL": "C.UTF-8",
                   "USER": "calibre", "LOGNAME": "calibre"}
            try:
                result = run([*launcher, "list", f"--library-path={library}"], env=env,
                             input=b"", text=False, timeout=30, kill_group=True)
            except subprocess.TimeoutExpired:
                raise Refusal("agathodaimon-nas-calibredb-timeout", step) from None
            if result.returncode != 0:
                raise Refusal("agathodaimon-nas-calibredb-failed", step, result.returncode)

            source_fd = os.open(library / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(source_fd, "rb") as source:
                metadata = os.fstat(source_fd)
                if (not stat.S_ISREG(metadata.st_mode) or not metadata.st_size
                        or (metadata.st_uid, metadata.st_gid) != (uid, gid)):
                    raise Refusal("agathodaimon-nas-calibre-metadata-invalid", step)
                # The verified NAS is XFS. Keep the destination inode unnamed
                # until it is complete, so even a racing writer cannot be replaced.
                target_fd = os.open(".", os.O_WRONLY | os.O_TMPFILE, 0o600, dir_fd=books_fd)
                with os.fdopen(target_fd, "wb") as target:
                    shutil.copyfileobj(source, target)
                    target.flush()
                    if root or os.fstat(target_fd).st_gid != gid:
                        os.fchown(target_fd, uid, gid)
                    os.fchmod(target_fd, stat.S_IMODE(metadata.st_mode) & 0o666)
                    os.fsync(target_fd)
                    verify_mount()
                    if not os.path.samestat(books, os.stat("books", dir_fd=root_fd, follow_symlinks=False)):
                        raise Refusal("agathodaimon-nas-path-escape", step)
                    try:
                        _seat_change(receipt, books_fd, mountpoint, path,
                                     lambda: os.link(f"/proc/self/fd/{target_fd}", name,
                                                     dst_dir_fd=books_fd, follow_symlinks=True), name)
                    except FileExistsError:
                        skip("already-present", present=True)
                        return
                    receipt["mutation_performed"] = True
                    os.fsync(books_fd)
        _record(receipt, step, True, path=path, skipped=False, present=True, uid=uid, gid=gid, rc=0)
    except Interrupted:
        raise
    except Refusal as failure:
        _record(receipt, step, False, path=path, reason=failure.signal_name, rc=failure.return_code)
        raise
    except OSError as failure:
        signal_name = "agathodaimon-nas-calibre-seed-failed"
        _record(receipt, step, False, path=path, reason=signal_name, errno=failure.errno)
        raise Refusal(signal_name, step, receipt=receipt) from None
    finally:
        if books_fd is not None:
            os.close(books_fd)


def _seed_portal_layout(receipt: dict[str, Any], info: dict[str, Any]) -> None:
    """Apply only the fixed role rows through descriptors rooted at the verified mount."""
    role = info.get("role")
    rows = PORTAL_FOLDER_LAYOUT.get(role) if isinstance(role, str) else None
    if rows is None:
        _record(receipt, "portal-layout-preflight", False, role=role, reason="role-invalid")
        raise Refusal("agathodaimon-nas-portal-layout-role-invalid",
                      "portal-layout-preflight", receipt=receipt)

    mountpoint = info["mountpoint"]
    try:
        mapper_identity = _device_identity(f"/dev/mapper/{info['mapper']}", "portal-layout-preflight")
    except Refusal as failure:
        _record(receipt, "portal-layout-preflight", False, reason=failure.signal_name,
                mapperIdentity=None)
        raise Refusal(failure.signal_name, "portal-layout-preflight",
                      failure.return_code, receipt) from None

    root_fd: int | None = None
    try:
        root_fd = _open_directory_nofollow(mountpoint)
        root_stat = os.fstat(root_fd)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise Refusal("agathodaimon-nas-mounted-root-invalid", "portal-layout-preflight")
        root_identity = (root_stat.st_dev, root_stat.st_ino)
        root_dev = root_stat.st_dev
        _permission_mount_guard(root_fd, mountpoint, mapper_identity, root_identity)
    except Refusal as failure:
        if root_fd is not None:
            try:
                os.close(root_fd)
            except OSError:
                pass
        _record(receipt, "portal-layout-preflight", False, reason=failure.signal_name,
                mapperIdentity=mapper_identity)
        raise Refusal(failure.signal_name, "portal-layout-preflight",
                      failure.return_code, receipt) from None
    except OSError:
        if root_fd is not None:
            try:
                os.close(root_fd)
            except OSError:
                pass
        _record(receipt, "portal-layout-preflight", False, reason="mounted-root-unreadable",
                mapperIdentity=mapper_identity)
        raise Refusal("agathodaimon-nas-mounted-root-unreadable",
                      "portal-layout-preflight", receipt=receipt) from None
    except BaseException:
        if root_fd is not None:
            try:
                os.close(root_fd)
            except OSError:
                pass
        raise

    try:
        _record(receipt, "portal-layout-preflight", True, mountpoint=mountpoint,
                mapperIdentity=mapper_identity, rootDevice=root_dev, nestedMounts=False)
        for relative, owner_name, group_name, mode in rows:
            expected_path = relative if isinstance(relative, str) and relative else "." if relative == "" else None
            expected_mode = f"{mode:04o}" if isinstance(mode, int) and not isinstance(mode, bool) else None
            expected: dict[str, Any] = {
                "expectedPath": expected_path, "expectedOwner": owner_name,
                "expectedGroup": group_name, "expectedMode": expected_mode,
                "expectedUid": None, "expectedGid": None,
            }

            path_valid = (isinstance(relative, str) and "\x00" not in relative
                          and not relative.startswith("/")
                          and (not relative or (posixpath.normpath(relative) == relative
                               and all(part not in {"", ".", ".."} for part in relative.split("/")))))
            names_valid = (isinstance(owner_name, str) and _SAFE_NAME.fullmatch(owner_name)
                           and isinstance(group_name, str) and _SAFE_NAME.fullmatch(group_name))
            mode_valid = (isinstance(mode, int) and not isinstance(mode, bool)
                          and 0 <= mode <= 0o777)
            if not path_valid or not names_valid or not mode_valid:
                _record(receipt, "portal-layout-row-refused", False, reason="declared-row-invalid",
                        **expected, **_portal_layout_actual(None, None))
                raise Refusal("agathodaimon-nas-portal-layout-row-invalid",
                              "portal-layout-row-refused", receipt=receipt)
            actual_path = posixpath.join(mountpoint, relative) if relative else mountpoint

            try:
                owner_entry = pwd.getpwnam(owner_name)
            except KeyError:
                _record(receipt, "portal-layout-row-skipped", True, skipped=True,
                        reason="owner-user-absent", **expected,
                        **_portal_layout_actual(None, None))
                continue
            except OSError:
                _record(receipt, "portal-layout-row-refused", False, reason="owner-user-unreadable",
                        **expected, **_portal_layout_actual(None, None))
                raise Refusal("agathodaimon-nas-portal-layout-user-unreadable",
                              "portal-layout-row-refused", receipt=receipt) from None
            expected["expectedUid"] = owner_entry.pw_uid

            try:
                group_entry = grp.getgrnam(group_name)
            except KeyError:
                _record(receipt, "portal-layout-row-refused", False, reason="owner-group-absent",
                        **expected, **_portal_layout_actual(None, None))
                raise Refusal("agathodaimon-nas-portal-layout-group-absent",
                              "portal-layout-row-refused", receipt=receipt) from None
            except OSError:
                _record(receipt, "portal-layout-row-refused", False, reason="owner-group-unreadable",
                        **expected, **_portal_layout_actual(None, None))
                raise Refusal("agathodaimon-nas-portal-layout-group-unreadable",
                              "portal-layout-row-refused", receipt=receipt) from None
            expected["expectedGid"] = group_entry.gr_gid

            current_fd: int | None = None
            row_recorded = False
            try:
                current_fd = os.dup(root_fd)
                if relative:
                    for component in relative.split("/"):
                        child_fd = _open_or_create_child(current_fd, component, root_dev, root_fd,
                                                         mountpoint, mapper_identity, receipt)
                        parent_fd = current_fd
                        current_fd = child_fd
                        try:
                            os.close(parent_fd)
                        except OSError:
                            pass
                _permission_mount_guard(root_fd, mountpoint, mapper_identity, root_identity)
                opened = os.fstat(current_fd)
                if opened.st_dev != root_dev:
                    raise Refusal("agathodaimon-nas-path-escape", "portal-layout-row-refused")
                active_fd = current_fd
                changed = (opened.st_uid, opened.st_gid) != (owner_entry.pw_uid, group_entry.gr_gid)
                if changed:
                    if not receipt.get("_seatDetails"):
                        receipt["mutation_performed"] = True
                    _seat_change(receipt, active_fd, mountpoint, actual_path,
                                 lambda: os.fchown(active_fd, owner_entry.pw_uid, group_entry.gr_gid))
                _permission_mount_guard(root_fd, mountpoint, mapper_identity, root_identity)
                if stat.S_IMODE(os.fstat(current_fd).st_mode) != mode:
                    changed = True
                    if not receipt.get("_seatDetails"):
                        receipt["mutation_performed"] = True
                    _seat_change(receipt, active_fd, mountpoint, actual_path,
                                 lambda: os.fchmod(active_fd, mode))
                _permission_mount_guard(root_fd, mountpoint, mapper_identity, root_identity)
                observed = _portal_layout_actual(current_fd, actual_path)
                if (observed["actualDevice"] != root_dev
                        or observed["uid"] != owner_entry.pw_uid
                        or observed["gid"] != group_entry.gr_gid
                        or observed["owner"] != owner_entry.pw_name
                        or observed["group"] != group_entry.gr_name
                        or observed["mode"] != expected_mode):
                    raise Refusal("agathodaimon-nas-portal-layout-readback-mismatch",
                                  "portal-layout-row-refused")
                _record(receipt, "portal-layout-row-readback", True, applied=changed, unchanged=not changed, skipped=False,
                        **expected, **observed)
                row_recorded = True
            except Refusal as failure:
                if not row_recorded:
                    _record(receipt, "portal-layout-row-refused", False,
                            reason=failure.signal_name, **expected,
                            **_portal_layout_actual(current_fd, actual_path if current_fd is not None else None))
                    row_recorded = True
                raise Refusal(failure.signal_name, "portal-layout-row-refused",
                              failure.return_code, receipt) from None
            except Exception as failure:
                if not row_recorded:
                    _record(receipt, "portal-layout-row-refused", False,
                            reason="directory-change-or-readback-failed", **expected,
                            **_portal_layout_actual(current_fd, actual_path if current_fd is not None else None))
                if receipt.get("_seatDetails") and isinstance(failure, OSError):
                    receipt.setdefault("failedPath", actual_path)
                    receipt.setdefault("errno", failure.errno)
                    raise Refusal("agathodaimon-nas-permission-change-failed",
                                  "portal-layout-row-refused", receipt=receipt) from None
                raise Refusal("agathodaimon-nas-portal-layout-row-failed",
                              "portal-layout-row-refused", receipt=receipt) from None
            finally:
                if current_fd is not None:
                    try:
                        os.close(current_fd)
                    except OSError:
                        pass
        if role == "primary":
            _seed_calibre_library(receipt, root_fd, mountpoint,
                                  lambda: _permission_mount_guard(root_fd, mountpoint, mapper_identity, root_identity))
    finally:
        if root_fd is not None:
            os.close(root_fd)
