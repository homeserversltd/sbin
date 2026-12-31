"""NAS mountpoint and descriptor-relative permission changes."""
from __future__ import annotations

import os
import posixpath
import pwd
import grp
import stat
from pathlib import Path
from typing import Any, Callable

from agathodaimon.storage.nas.runtime import _device_identity, _mountinfo, Refusal, runtime_path

from ._setup_support import _record

PortalFolderLayoutRow = tuple[str, str, str, int]
PORTAL_FOLDER_LAYOUT: dict[str, tuple[PortalFolderLayoutRow, ...]] = {
    "primary": (
        ("", "www-data", "www-data", 0o777),
        ("books", "calibre", "www-data", 0o775),
        ("books/upload", "calibre", "www-data", 0o775),
        ("downloads", "debian-transmission", "www-data", 0o775),
        ("media", "jellyfin", "www-data", 0o775),
        ("music", "navidrome", "www-data", 0o775),
        ("photos", "piwigo", "www-data", 0o777),
    ),
    "backup": (
        ("", "www-data", "www-data", 0o777),
    ),
}


def _ensure_mountpoint_directory(path: str) -> None:
    path = str(runtime_path(path))
    try:
        st = os.lstat(path)
    except OSError:
        raise Refusal("agathodaimon-nas-mountpoint-readback-failed", "mountpoint-preflight")
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise Refusal("agathodaimon-nas-mountpoint-not-directory", "mountpoint-preflight")
    try:
        with os.scandir(path) as entries:
            if next(entries, None) is not None:
                raise Refusal("agathodaimon-nas-mountpoint-not-empty", "mountpoint-preflight")
    except Refusal:
        raise
    except OSError:
        raise Refusal("agathodaimon-nas-mountpoint-readback-failed", "mountpoint-preflight")


def _same_filesystem_tree(path: str, root_dev: int) -> list[Path]:
    result: list[Path] = []
    stack = [Path(runtime_path(path))]
    while stack:
        current = stack.pop()
        try:
            st = os.lstat(current)
        except OSError:
            raise Refusal("agathodaimon-nas-path-readback-failed", "permissions-readback")
        if stat.S_ISLNK(st.st_mode) or st.st_dev != root_dev:
            raise Refusal("agathodaimon-nas-path-escape", "permissions-readback")
        result.append(current)
        if stat.S_ISDIR(st.st_mode):
            try:
                with os.scandir(current) as entries:
                    children = [Path(entry.path) for entry in entries]
            except OSError:
                raise Refusal("agathodaimon-nas-path-readback-failed", "permissions-readback")
            stack.extend(children)
    return result


def _open_directory_nofollow(path: str) -> int:
    path = str(runtime_path(path))
    if not Path(path).is_absolute() or any(part in {".", ".."} for part in Path(path).parts):
        raise OSError("unsafe-directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open("/", flags)
    try:
        for component in Path(path).parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _permission_mount_guard(root_fd: int, mountpoint: str, mapper_identity: str,
                            root_identity: tuple[int, int]) -> None:
    root_stat = os.fstat(root_fd)
    if (root_stat.st_dev, root_stat.st_ino) != root_identity:
        raise Refusal("agathodaimon-nas-mount-readback-mismatch", "permissions-boundary")
    current_fd = None
    try:
        current_fd = _open_directory_nofollow(mountpoint)
        current = os.fstat(current_fd)
    except OSError:
        raise Refusal("agathodaimon-nas-mount-readback-mismatch", "permissions-boundary")
    finally:
        if current_fd is not None:
            os.close(current_fd)
    current_identity = f"{os.major(current.st_dev)}:{os.minor(current.st_dev)}"
    if (current.st_dev, current.st_ino) != root_identity or current_identity != mapper_identity:
        raise Refusal("agathodaimon-nas-mount-readback-mismatch", "permissions-boundary")
    entries = _mountinfo()
    roots = [entry for entry in entries if entry["target"] == mountpoint]
    nested = [entry for entry in entries if entry["target"].startswith(mountpoint + "/")]
    if len(roots) != 1 or roots[0]["dev"] != mapper_identity or roots[0]["fstype"] != "xfs" or nested:
        raise Refusal("agathodaimon-nas-mount-readback-mismatch", "permissions-boundary")


def _seat_path(fd: int, mountpoint: str, fallback: str, child: str | None = None) -> str:
    """Translate an open descriptor to the role path for seat's transient receipt."""
    try:
        physical = os.readlink(f"/proc/self/fd/{fd}")
        root = str(runtime_path(mountpoint))
        if child is not None:
            physical = os.path.join(physical, child)
        if physical == root:
            return mountpoint
        if physical.startswith(root + "/"):
            return mountpoint + physical[len(root):]
    except (OSError, Refusal):
        pass
    return fallback


def _seat_change(receipt: dict[str, Any], fd: int, mountpoint: str, fallback: str,
                 operation: Callable[[], None], child: str | None = None) -> None:
    if not receipt.get("_seatDetails"):
        operation()
        return
    path = _seat_path(fd, mountpoint, fallback, child)
    try:
        operation()
    except OSError as failure:
        if child is None or not isinstance(failure, FileExistsError):
            receipt["_mutationAttempted"] = True
            receipt.update(failedPath=path, errno=failure.errno)
        raise
    receipt["_mutationAttempted"] = True
    receipt["mutation_performed"] = True
    if path not in receipt["changedPaths"]:
        receipt["changedPaths"].append(path)


def _seat_final_permissions(info: dict[str, Any], path: str, default: tuple[int, int, int]) -> tuple[int, int, int]:
    """Use the last setup writer for each path, avoiding repeat permission churn."""
    target = default
    for application in info["config"]["applications"]:
        for root in application["paths"]:
            if path == root or (application["recursive"] and path.startswith(root.rstrip("/") + "/")):
                mode = application["mode"] | stat.S_IWGRP if path == root else application["mode"]
                target = (application["uid"], application["gid"], mode)
    mountpoint = info["mountpoint"]
    role = info.get("role")
    rows = PORTAL_FOLDER_LAYOUT.get(role, ()) if isinstance(role, str) else ()
    for relative, owner, group, mode in rows:
        portal = posixpath.join(mountpoint, relative) if relative else mountpoint
        if path == portal:
            try:
                target = (pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid, mode)
            except KeyError:
                pass  # Portal seating decides whether the absent identity is a skip or refusal.
    return target


def _open_or_create_child(parent_fd: int, component: str, root_dev: int, root_fd: int,
                          mountpoint: str, mapper_identity: str, receipt: dict[str, Any]) -> int:
    if component in {"", ".", ".."} or "/" in component:
        raise Refusal("agathodaimon-nas-config-path-invalid", "permissions-preflight")
    root_stat = os.fstat(root_fd)
    _permission_mount_guard(root_fd, mountpoint, mapper_identity, (root_stat.st_dev, root_stat.st_ino))
    if os.fstat(parent_fd).st_dev != root_dev:
        raise Refusal("agathodaimon-nas-path-escape", "permissions-preflight")
    try:
        _seat_change(receipt, parent_fd, mountpoint, mountpoint,
                     lambda: os.mkdir(component, 0o755, dir_fd=parent_fd), component)
        receipt["mutation_performed"] = True
    except FileExistsError:
        pass
    except OSError:
        if receipt.get("_seatDetails"):
            raise Refusal("agathodaimon-nas-permission-change-failed", "permissions-create") from None
        raise Refusal("agathodaimon-nas-directory-create-failed", "permissions-create")
    try:
        child_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                           dir_fd=parent_fd)
    except OSError:
        raise Refusal("agathodaimon-nas-path-escape", "permissions-preflight")
    try:
        st = os.fstat(child_fd)
        if st.st_dev != root_dev:
            raise Refusal("agathodaimon-nas-path-escape", "permissions-preflight")
        _permission_mount_guard(root_fd, mountpoint, mapper_identity,
                                (os.fstat(root_fd).st_dev, os.fstat(root_fd).st_ino))
        return child_fd
    except BaseException:
        try:
            os.close(child_fd)
        except OSError:
            pass
        raise


def _collect_fd_tree(directory_fd: int, root_dev: int) -> list[int]:
    targets = [os.dup(directory_fd)]
    stack = [directory_fd]
    try:
        while stack:
            parent = stack.pop()
            for name in os.listdir(parent):
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if st.st_dev != root_dev or stat.S_ISLNK(st.st_mode):
                    raise Refusal("agathodaimon-nas-path-escape", "permissions-readback")
                if stat.S_ISDIR(st.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                                    dir_fd=parent)
                elif stat.S_ISREG(st.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                                    dir_fd=parent)
                else:
                    raise Refusal("agathodaimon-nas-path-kind-refused", "permissions-readback")
                opened = os.fstat(child)
                if (opened.st_dev != root_dev or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino)):
                    os.close(child)
                    raise Refusal("agathodaimon-nas-path-escape", "permissions-readback")
                targets.append(child)
                if stat.S_ISDIR(opened.st_mode):
                    stack.append(child)
        return targets
    except Exception:
        for fd in targets:
            os.close(fd)
        raise


def _apply_permissions(receipt: dict[str, Any], info: dict[str, Any]) -> None:
    mountpoint = info["mountpoint"]
    expected_mapper = _device_identity(f"/dev/mapper/{info['mapper']}", "permissions-preflight")
    try:
        root_fd = _open_directory_nofollow(mountpoint)
    except OSError:
        raise Refusal("agathodaimon-nas-mounted-root-unreadable", "permissions-preflight")
    try:
        root_stat = os.fstat(root_fd)
        if not stat.S_ISDIR(root_stat.st_mode):
            raise Refusal("agathodaimon-nas-mounted-root-invalid", "permissions-preflight")
        root_identity = (root_stat.st_dev, root_stat.st_ino)
        root_dev = root_stat.st_dev
        if f"{os.major(root_dev)}:{os.minor(root_dev)}" != expected_mapper:
            raise Refusal("agathodaimon-nas-mount-readback-mismatch", "permissions-preflight")
        _permission_mount_guard(root_fd, mountpoint, expected_mapper, root_identity)
        for app in info["config"]["applications"]:
            for path in app["paths"]:
                relative = path[len(mountpoint):].lstrip("/")
                components = relative.split("/") if relative else []
                current_fd = os.dup(root_fd)
                targets: list[int] = []
                try:
                    for component in components:
                        _permission_mount_guard(root_fd, mountpoint, expected_mapper, root_identity)
                        child_fd = _open_or_create_child(current_fd, component, root_dev, root_fd,
                                                         mountpoint, expected_mapper, receipt)
                        os.close(current_fd)
                        current_fd = child_fd
                    targets = _collect_fd_tree(current_fd, root_dev) if app["recursive"] else [os.dup(current_fd)]
                    expected_permissions: list[tuple[int, int, int]] = []
                    for fd in targets:
                        st = os.fstat(fd)
                        if st.st_dev != root_dev:
                            raise Refusal("agathodaimon-nas-path-escape", "permissions-apply")
                        _permission_mount_guard(root_fd, mountpoint, expected_mapper, root_identity)
                        current_stat = os.fstat(current_fd)
                        mode = app["mode"] | stat.S_IWGRP if (st.st_dev, st.st_ino) == (current_stat.st_dev, current_stat.st_ino) else app["mode"]
                        uid, gid = app["uid"], app["gid"]
                        if receipt.get("_seatDetails"):
                            uid, gid, mode = _seat_final_permissions(info, _seat_path(fd, mountpoint, path), (uid, gid, mode))
                        expected_permissions.append((uid, gid, mode))
                        if (st.st_uid, st.st_gid) != (uid, gid):
                            if not receipt.get("_seatDetails"):
                                receipt["mutation_performed"] = True
                            _seat_change(receipt, fd, mountpoint, path,
                                         lambda: os.fchown(fd, uid, gid))
                        _permission_mount_guard(root_fd, mountpoint, expected_mapper, root_identity)
                        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
                            if not receipt.get("_seatDetails"):
                                receipt["mutation_performed"] = True
                            _seat_change(receipt, fd, mountpoint, path, lambda: os.fchmod(fd, mode))
                    observed_entries = [os.fstat(fd) for fd in targets]
                    current = os.fstat(current_fd)
                    all_permissions = all(
                        entry.st_dev == root_dev and (entry.st_uid, entry.st_gid, stat.S_IMODE(entry.st_mode)) == expected
                        for entry, expected in zip(observed_entries, expected_permissions))
                    _record(receipt, "permissions-readback", all_permissions, application=app["application"],
                            path=path, uid=current.st_uid, gid=current.st_gid, mode=stat.S_IMODE(current.st_mode),
                            recursive=app["recursive"], entries=len(targets), allEntriesMatched=all_permissions)
                    if not all_permissions:
                        raise Refusal("agathodaimon-nas-permission-readback-mismatch", "permissions-readback")
                except Refusal:
                    raise
                except OSError as failure:
                    if receipt.get("_seatDetails"):
                        receipt.setdefault("failedPath", path)
                        receipt.setdefault("errno", failure.errno)
                    raise Refusal("agathodaimon-nas-permission-change-failed", "permissions-apply")
                finally:
                    for fd in targets:
                        os.close(fd)
                    os.close(current_fd)
    finally:
        os.close(root_fd)
