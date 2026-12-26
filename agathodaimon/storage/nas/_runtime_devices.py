"""Fixed NAS roles, block identity, and kernel device topology."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from ._runtime_core import (
    _assert_inside_scratch,
    _decode_output,
    Refusal,
    _run,
    runtime_path,
    _scratch_root,
)

BLKID = "/usr/sbin/blkid"

MOUNTINFO = "/proc/self/mountinfo"
SYS_DEV_BLOCK = "/sys/dev/block"

STAT_FIXTURE = "/dev/.agathodaimon-stat.json"
MOUNT_ESCAPE = re.compile(r"\\([0-7]{3})")

_IDENTITY = re.compile(r"^(0|[1-9][0-9]*):(0|[1-9][0-9]*)$")

ROLE: dict[str, dict[str, str]] = {
    "primary": {
        "key": "nas",
        "service": "nas",
        "partlabel": "homeserver-primary-nas",
        "mapper": "homeserver-primary-nas",
        "mountpoint": "/mnt/nas",
        "mount_unit": "mnt-nas.mount",
        "open_unit": "homeserver-nas-open@primary.service",
    },
    "backup": {
        "key": "nas_backup",
        "service": "nas_backup",
        "partlabel": "homeserver-backup-nas",
        "mapper": "homeserver-backup-nas",
        "mountpoint": "/mnt/nas_backup",
        "mount_unit": "mnt-nas_backup.mount",
        "open_unit": "homeserver-nas-open@backup.service",
    },
}


def _role_info(role: str) -> dict[str, str]:
    if not isinstance(role, str) or role not in ROLE:
        raise Refusal("agathodaimon-nas-role-invalid", "request")
    return ROLE[role]


def _fixture_identity(path: str, section: str) -> str | None:
    """Read a projected identity only from explicit scratch fixture metadata."""
    root = _scratch_root()
    if root is None:
        return None
    fixture = runtime_path(STAT_FIXTURE)
    try:
        before = os.lstat(fixture)
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
            raise OSError("fixture-not-regular")
        fd = os.open(fixture, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0))
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino) or opened.st_size > 65536:
                raise OSError("fixture-raced-or-large")
            chunks: list[bytes] = []
            remaining = 65537
            while remaining:
                chunk = os.read(fd, min(16384, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > 65536:
                raise OSError("fixture-large")
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, json.JSONDecodeError, RuntimeError):
        raise Refusal("agathodaimon-nas-scratch-stat-fixture-invalid", "scratch-stat-fixture") from None
    if not isinstance(data, dict):
        raise Refusal("agathodaimon-nas-scratch-stat-fixture-invalid", "scratch-stat-fixture")
    table = data.get(section)
    if not isinstance(table, dict) or path not in table:
        return None
    item = table[path]
    if isinstance(item, str):
        identity = item
    elif isinstance(item, dict):
        major, minor = item.get("major"), item.get("minor")
        if (isinstance(major, bool) or not isinstance(major, int) or major < 0
                or isinstance(minor, bool) or not isinstance(minor, int) or minor < 0):
            raise Refusal("agathodaimon-nas-scratch-stat-fixture-invalid", "scratch-stat-fixture")
        identity = f"{major}:{minor}"
    else:
        raise Refusal("agathodaimon-nas-scratch-stat-fixture-invalid", "scratch-stat-fixture")
    if not _IDENTITY.fullmatch(identity):
        raise Refusal("agathodaimon-nas-scratch-stat-fixture-invalid", "scratch-stat-fixture")
    return identity


def _stat_block(path: str, step: str) -> tuple[int, int, os.stat_result]:
    mapped = runtime_path(path)
    try:
        metadata = os.stat(mapped)
    except OSError:
        raise Refusal("agathodaimon-nas-device-unobservable", step) from None
    if stat.S_ISBLK(metadata.st_mode):
        return os.major(metadata.st_rdev), os.minor(metadata.st_rdev), metadata
    projected = _fixture_identity(path, "devices")
    if projected is None:
        raise Refusal("agathodaimon-nas-block-device-required", step)
    major, minor = (int(value) for value in projected.split(":"))
    return major, minor, metadata


def _device_identity(path: str, step: str) -> str:
    major, minor, _ = _stat_block(path, step)
    return f"{major}:{minor}"


def _stat_path_identity(path: str, step: str) -> str:
    mapped = runtime_path(path)
    try:
        metadata = os.stat(mapped, follow_symlinks=False)
    except OSError:
        raise Refusal("agathodaimon-nas-path-unobservable", step) from None
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise Refusal("agathodaimon-nas-mountpoint-not-directory", step)
    projected = _fixture_identity(path, "paths")
    if projected is not None:
        return projected
    return f"{os.major(metadata.st_dev)}:{os.minor(metadata.st_dev)}"


def _mountinfo() -> list[dict[str, str]]:
    try:
        raw = runtime_path(MOUNTINFO).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise Refusal("agathodaimon-nas-mount-census-unavailable", "mount-census") from None
    entries: list[dict[str, str]] = []
    for line in raw.splitlines():
        before, separator, after = line.partition(" - ")
        fields, tail = before.split(), after.split()
        if not separator or len(fields) < 6 or len(tail) < 2 or not re.fullmatch(r"\d+:\d+", fields[2]):
            raise Refusal("agathodaimon-nas-mount-census-invalid", "mount-census")
        unescape = lambda value: MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), value)
        entries.append({
            "dev": fields[2], "root": unescape(fields[3]), "target": unescape(fields[4]),
            "source": unescape(tail[1]), "fstype": tail[0],
            "superOptions": unescape(tail[2]) if len(tail) > 2 else "",
        })
    if not entries:
        raise Refusal("agathodaimon-nas-mount-census-empty", "mount-census")
    return entries


def _mount_for_target(entries: list[dict[str, str]], target: str) -> dict[str, str] | None:
    found = [entry for entry in entries if entry.get("target") == target]
    if len(found) > 1:
        raise Refusal("agathodaimon-nas-mount-ambiguous", "mount-census")
    return found[0] if found else None


def _safe_resolve(path: Path, step: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        raise Refusal("agathodaimon-nas-block-graph-incomplete", step) from None
    root = _scratch_root()
    if root is not None:
        _assert_inside_scratch(resolved, root)
    return resolved


def _sysfs_dev(path: Path) -> str:
    root = _scratch_root()
    if root is not None:
        _assert_inside_scratch(path / "dev", root)
    try:
        value = (path / "dev").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise Refusal("agathodaimon-nas-block-graph-incomplete", "block-graph") from None
    if not _IDENTITY.fullmatch(value):
        raise Refusal("agathodaimon-nas-block-graph-invalid", "block-graph")
    return value


def _block_graph() -> tuple[dict[str, set[str]], dict[str, str]]:
    """Build the undirected partition/slave identity component graph."""
    root_path = runtime_path(SYS_DEV_BLOCK)
    try:
        names = sorted(os.listdir(root_path))
    except OSError:
        raise Refusal("agathodaimon-nas-block-graph-unavailable", "block-graph") from None
    if not names:
        raise Refusal("agathodaimon-nas-block-graph-empty", "block-graph")
    edges: dict[str, set[str]] = {}
    paths: dict[str, str] = {}
    for name in names:
        if not _IDENTITY.fullmatch(name):
            raise Refusal("agathodaimon-nas-block-graph-invalid", "block-graph")
        resolved = _safe_resolve(root_path / name, "block-graph")
        identity = _sysfs_dev(resolved)
        if identity != name:
            raise Refusal("agathodaimon-nas-block-graph-identity-mismatch", "block-graph")
        edges.setdefault(identity, set())
        paths[identity] = "/dev/" + resolved.name
        partition_file = resolved / "partition"
        root = _scratch_root()
        if root is not None:
            _assert_inside_scratch(partition_file, root)
        try:
            is_partition = partition_file.exists()
        except OSError:
            raise Refusal("agathodaimon-nas-block-graph-incomplete", "block-graph") from None
        if is_partition:
            parent = _sysfs_dev(_safe_resolve(resolved.parent, "block-graph"))
            edges.setdefault(parent, set()).add(identity)
            edges[identity].add(parent)
        slaves = resolved / "slaves"
        try:
            if root is not None:
                _assert_inside_scratch(slaves, root)
            slave_names = sorted(os.listdir(slaves)) if slaves.is_dir() else []
        except OSError:
            raise Refusal("agathodaimon-nas-block-graph-incomplete", "block-graph") from None
        for slave_name in slave_names:
            if not slave_name or "/" in slave_name or slave_name in {".", ".."}:
                raise Refusal("agathodaimon-nas-block-graph-invalid", "block-graph")
            slave_resolved = _safe_resolve(slaves / slave_name, "block-graph")
            child = _sysfs_dev(slave_resolved)
            edges.setdefault(child, set()).add(identity)
            edges[identity].add(child)
    return edges, paths


def _component(edges: dict[str, set[str]], start: str) -> set[str]:
    if start not in edges:
        raise Refusal("agathodaimon-nas-block-identity-unobserved", "block-graph")
    seen, stack = {start}, [start]
    while stack:
        current = stack.pop()
        for other in edges.get(current, set()):
            if other not in seen:
                seen.add(other)
                stack.append(other)
    return seen


def _direct_slaves(identity: str) -> set[str]:
    root_path = runtime_path(SYS_DEV_BLOCK)
    device = _safe_resolve(root_path / identity, "mapper-backing-readback")
    slaves = device / "slaves"
    try:
        root = _scratch_root()
        if root is not None:
            _assert_inside_scratch(slaves, root)
        names = sorted(os.listdir(slaves))
    except OSError:
        raise Refusal("agathodaimon-nas-mapper-backing-unobservable", "mapper-backing-readback") from None
    result = set()
    for name in names:
        if not name or "/" in name or name in {".", ".."}:
            raise Refusal("agathodaimon-nas-block-graph-invalid", "mapper-backing-readback")
        result.add(_sysfs_dev(_safe_resolve(slaves / name, "mapper-backing-readback")))
    return result


def _list_holders(identity: str) -> list[str]:
    root_path = runtime_path(SYS_DEV_BLOCK)
    device = _safe_resolve(root_path / identity, "block-holders-readback")
    holders = device / "holders"
    try:
        root = _scratch_root()
        if root is not None:
            _assert_inside_scratch(holders, root)
        names = sorted(os.listdir(holders))
    except OSError:
        raise Refusal("agathodaimon-nas-block-holders-unreadable", "block-holders-readback") from None
    if any(not name or "/" in name or name in {".", ".."} for name in names):
        raise Refusal("agathodaimon-nas-block-holders-invalid", "block-holders-readback")
    return names


def _sysfs_block_name(identity: str) -> str:
    root_path = runtime_path(SYS_DEV_BLOCK)
    return _safe_resolve(root_path / identity, "block-holder-readback").name


def role_partition(role: str) -> str:
    """Resolve and verify the fixed role PARTLABEL, or refuse by name."""
    if os.geteuid() != 0:
        raise Refusal("agathodaimon-nas-root-required", "root-preflight")
    info = _role_info(role)
    label_path = f"/dev/disk/by-partlabel/{info['partlabel']}"
    try:
        os.lstat(runtime_path(label_path))
    except FileNotFoundError:
        raise Refusal("agathodaimon-nas-partlabel-absent", "partlabel-readback") from None
    except OSError:
        raise Refusal("agathodaimon-nas-partition-unavailable", "partlabel-readback") from None
    try:
        _device_identity(label_path, "partlabel-device-readback")
    except Refusal as failure:
        if failure.signal_name in {"agathodaimon-nas-block-device-required", "agathodaimon-nas-device-unobservable"}:
            raise Refusal("agathodaimon-nas-partition-unavailable", "partlabel-readback",
                          failure.return_code) from None
        raise
    try:
        result = _run([BLKID, "-s", "PARTLABEL", "-o", "value", "--", label_path],
                      step="partlabel-readback")
    except Refusal as failure:
        raise Refusal("agathodaimon-nas-partlabel-unobservable", "partlabel-readback",
                      failure.return_code) from None
    observed = _decode_output(result, "partlabel-readback") if result.returncode == 0 else ""
    if result.returncode != 0 or observed != info["partlabel"]:
        raise Refusal("agathodaimon-nas-partlabel-missing-or-mismatch", "partlabel-readback",
                      result.returncode)
    return label_path
