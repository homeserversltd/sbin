"""Fixed-unit validation and NAS mapper and mount readback."""
from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from ._runtime_core import (
    _assert_inside_scratch,
    _decode_output,
    _fail,
    _record,
    Refusal,
    _require_root,
    _run,
    _scratch_root,
    runtime_path,
    _systemctl,
)
from ._runtime_devices import (
    _device_identity,
    _direct_slaves,
    _IDENTITY,
    _list_holders,
    _mount_for_target,
    _mountinfo,
    _role_info,
    _safe_resolve,
    _stat_path_identity,
    SYS_DEV_BLOCK,
    _sysfs_dev,
)

CRYPTSETUP = "/usr/sbin/cryptsetup"

FINDMNT = "/usr/bin/findmnt"

# Linux XFS UAPI: _IOR('X', 127, struct xfs_bulkstat_req), a 64-byte header.
_XFS_IOC_BULKSTAT = 0x8040587F

UNIT_DIR = "/etc/systemd/system"

_SAFE_UNIT = re.compile(r"^[A-Za-z0-9_.@-]+\.(?:service|mount)$")


def _unit_file_readback(receipt: dict[str, Any], unit: str, template_path: str) -> None:
    path = runtime_path(template_path)
    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or before.st_uid != 0:
            _fail(receipt, "agathodaimon-nas-fixed-unit-file-invalid", "fixed-unit-file-readback",
                  unit=unit, exists=True, regular=stat.S_ISREG(before.st_mode), owner=before.st_uid)
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0))
        try:
            opened = os.fstat(fd)
            if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    or not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0):
                _fail(receipt, "agathodaimon-nas-fixed-unit-file-raced", "fixed-unit-file-readback",
                      unit=unit, exists=True)
        finally:
            os.close(fd)
    except FileNotFoundError:
        _fail(receipt, "agathodaimon-nas-fixed-unit-file-missing", "fixed-unit-file-readback",
              unit=unit, exists=False)
    except Refusal:
        raise
    except OSError:
        _fail(receipt, "agathodaimon-nas-fixed-unit-file-unreadable", "fixed-unit-file-readback",
              unit=unit, exists=None)
    _record(receipt, "fixed-unit-file-readback", True, unit=unit, exists=True, regular=True)


def _systemctl_load_state(receipt: dict[str, Any], unit: str) -> str:
    result = _systemctl("show", unit, "--property=LoadState", "--value", step="systemd-load-state")
    if result.returncode != 0:
        _fail(receipt, "agathodaimon-nas-unit-state-unreadable", "systemd-load-state",
              result.returncode, unit=unit)
    state = _decode_output(result, "systemd-load-state")
    _record(receipt, "systemd-load-state", state == "loaded", unit=unit, loadState=state,
            rc=result.returncode)
    if state != "loaded":
        raise Refusal("agathodaimon-nas-fixed-unit-not-loaded", "systemd-load-state",
                      result.returncode, receipt)
    return state


def _systemctl_state(receipt: dict[str, Any], action: str, unit: str,
                     allowed: set[int] = {0}) -> tuple[int, str]:
    if not _SAFE_UNIT.fullmatch(unit) or action not in {"is-active", "start", "stop"}:
        _fail(receipt, "agathodaimon-nas-systemd-request-invalid", "systemd-request", unit=unit)
    try:
        result = _systemctl(action, unit, step="systemd-" + action,
                            timeout=180 if action in {"start", "stop"} else 30)
    except Refusal as failure:
        raise Refusal(failure.signal_name, failure.step, failure.return_code, receipt) from None
    state = result.stdout.decode("utf-8", "ignore").strip()[:64]
    safe_state = state if state in {"active", "inactive", "failed", "activating", "deactivating",
                                    "enabled", "disabled", "static", "masked"} else "other"
    _record(receipt, "systemd-" + action, result.returncode in allowed, unit=unit,
            state=safe_state, rc=result.returncode)
    if result.returncode not in allowed:
        raise Refusal("agathodaimon-nas-systemd-command-failed", "systemd-" + action,
                      result.returncode, receipt)
    return result.returncode, state


def require_fixed_units(role: str, receipt: dict[str, Any],
                        require_mount_inactive: bool = False) -> dict[str, dict[str, Any]]:
    """Require both fixed unit files and loaded manager units; return pre-state."""
    info = _role_info(role)
    _require_root(receipt)
    template = "homeserver-nas-open@.service"
    selected = {
        "opener": (info["open_unit"], f"{UNIT_DIR}/{template}"),
        "mount": (info["mount_unit"], f"{UNIT_DIR}/{info['mount_unit']}"),
    }
    snapshots: dict[str, dict[str, Any]] = {}
    for name, (unit, path) in selected.items():
        _unit_file_readback(receipt, unit, path)
        _systemctl_load_state(receipt, unit)
        try:
            rc, state = _systemctl_state(receipt, "is-active", unit, {0, 3})
        except Refusal as failure:
            raise
        if (rc == 0 and state != "active") or (rc == 3 and state != "inactive"):
            _fail(receipt, "agathodaimon-nas-unit-state-unreadable", "systemd-state-readback",
                  unit=unit, state=state[:64])
        snapshots[name] = {"unit": unit, "state": state, "active": state == "active", "rc": rc}
    receipt["unitStatesBefore"] = {name: dict(value) for name, value in snapshots.items()}
    if require_mount_inactive and snapshots["mount"]["active"]:
        _fail(receipt, "agathodaimon-nas-mount-unit-active", "fixed-unit-inactive-preflight",
              unit=snapshots["mount"]["unit"], active=True)
    return snapshots


def _parse_status_backing(output: bytes) -> str | None:
    try:
        text = output.decode("utf-8")
    except UnicodeError:
        return None
    values = re.findall(r"(?m)^\s*device:\s*(\S+)\s*$", text)
    return values[0] if len(values) == 1 else None


def _mapper_state(receipt: dict[str, Any], info: dict[str, Any]) -> dict[str, Any]:
    """Observe canonical mapper and prove its direct LUKS backing identity."""
    mapper = info.get("mapper")
    partition = info.get("partition")
    if not isinstance(mapper, str) or not re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", mapper):
        _fail(receipt, "agathodaimon-nas-mapper-invalid", "mapper-readback")
    path = f"/dev/mapper/{mapper}"
    try:
        mapped_path = runtime_path(path)
        os.lstat(mapped_path)
    except FileNotFoundError:
        observed = {"exists": False, "backingMatches": False}
        _record(receipt, "mapper-readback", True, **observed)
        return observed
    except OSError:
        _fail(receipt, "agathodaimon-nas-mapper-readback-failed", "mapper-readback")
    try:
        os.stat(mapped_path)
    except OSError:
        _fail(receipt, "agathodaimon-nas-mapper-readback-failed", "mapper-readback",
              exists=True, observed="mapper-target-unreadable")
    try:
        mapper_identity = _device_identity(path, "mapper-readback")
    except Refusal as failure:
        _fail(receipt, "agathodaimon-nas-mapper-not-block", "mapper-readback",
              observed=failure.signal_name)
    try:
        result = _run([CRYPTSETUP, "status", mapper], step="mapper-readback")
    except Refusal as failure:
        raise Refusal("agathodaimon-nas-mapper-readback-failed", "mapper-readback",
                      failure.return_code, receipt) from None
    if result.returncode != 0:
        _fail(receipt, "agathodaimon-nas-mapper-readback-failed", "mapper-readback",
              result.returncode, exists=True, identity=mapper_identity)
    status_backing = _parse_status_backing(result.stdout)
    if not isinstance(partition, str):
        _fail(receipt, "agathodaimon-nas-mapper-backing-unobservable", "mapper-backing-readback",
              exists=True, identity=mapper_identity)
    try:
        expected_identity = _device_identity(partition, "mapper-backing-readback")
        status_identity = _device_identity(status_backing, "mapper-backing-readback") if status_backing else None
        direct_slaves = _direct_slaves(mapper_identity)
    except Refusal as failure:
        raise Refusal("agathodaimon-nas-mapper-backing-unobservable", "mapper-backing-readback",
                      failure.return_code, receipt) from None
    backing_matches = (status_identity == expected_identity and direct_slaves == {expected_identity})
    observed = {
        "exists": True, "block": True, "identity": mapper_identity,
        "statusRc": result.returncode, "backingMatches": backing_matches,
        "backingIdentity": status_identity, "expectedBackingIdentity": expected_identity,
        "directSlaveCount": len(direct_slaves),
    }
    _record(receipt, "mapper-readback", backing_matches, **observed)
    if not backing_matches:
        raise Refusal("agathodaimon-nas-mapper-backing-mismatch", "mapper-readback",
                      result.returncode, receipt)
    return observed


def _stale_mapper_identity(mapper: str, live_partition_id: str | None) -> tuple[str, str] | None:
    """Return the mapper identity and DM UUID only for proven absent LUKS backing."""
    try:
        identity = _device_identity(f"/dev/mapper/{mapper}", "mapper-backing-readback")
        index = runtime_path(SYS_DEV_BLOCK)
        device = _safe_resolve(index / identity, "mapper-backing-readback")
        if _sysfs_dev(device) != identity:
            return None
        name = _safe_resolve(device / "dm/name", "mapper-backing-readback").read_text(encoding="ascii").strip()
        uuid = _safe_resolve(device / "dm/uuid", "mapper-backing-readback").read_text(encoding="ascii").strip()
        if name != mapper or not re.fullmatch(r"CRYPT-LUKS[12]-[0-9a-fA-F]{32}-" + re.escape(mapper), uuid):
            return None

        def missing_backing() -> tuple[str, str] | None:
            # Without a readable slave ID, corroborate sysfs ENOENT with the DM table.
            status = _run([CRYPTSETUP, "status", mapper], step="stale-backing-readback")
            if status.returncode == 0 and _parse_status_backing(status.stdout) == "(null)":
                return identity, uuid
            return None

        slaves = _safe_resolve(device / "slaves", "mapper-backing-readback")
        entries = list(slaves.iterdir())
        if not entries:
            return missing_backing()
        if len(entries) != 1 or not entries[0].is_symlink():
            return None
        root = _scratch_root()
        if root is not None:
            _assert_inside_scratch(entries[0], root)
        try:
            target = entries[0].resolve(strict=True)
        except FileNotFoundError:
            return missing_backing()
        # Read the dev attribute without conflating missing with denial or malformed bytes.
        try:
            if root is not None:
                _assert_inside_scratch(target / "dev", root)
            slave_id = (target / "dev").read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return missing_backing()
        if not _IDENTITY.fullmatch(slave_id) or slave_id == live_partition_id:
            return None
        try:
            if root is not None:
                _assert_inside_scratch(index / slave_id, root)
            (index / slave_id).resolve(strict=True)
        except FileNotFoundError:
            return identity, uuid
        # Any registered backing, including a different live partition, vetoes cleanup.
    except (Refusal, OSError, RuntimeError, UnicodeError):
        pass
    return None


def _xfs_is_shutdown(mountpoint: str, identity: str) -> bool:
    """On XFS BULKSTAT checks shutdown (EIO) before rejecting zero records (EINVAL)."""
    try:
        fd = os.open(runtime_path(mountpoint), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        dev = os.fstat(fd).st_dev
        if f"{os.major(dev)}:{os.minor(dev)}" != identity:
            return False
        try:
            fcntl.ioctl(fd, _XFS_IOC_BULKSTAT, bytearray(64))
        except OSError as error:
            return error.errno == errno.EIO
        return False
    finally:
        os.close(fd)


def _mount_readback(info: dict[str, Any]) -> dict[str, Any]:
    """Read back exact target, XFS type and mapper identity from independent views."""
    mountpoint = info["mountpoint"]
    entries = _mountinfo()
    matches = [entry for entry in entries if entry["target"] == mountpoint]
    try:
        findmnt = _run([FINDMNT, "--json", "--mountpoint", mountpoint,
                        "--output", "SOURCE,FSTYPE,MAJ:MIN,TARGET"],
                       step="findmnt-mount-readback")
    except Refusal as failure:
        return {"mounted": True, "sourceMatches": False,
                "fstype": matches[0]["fstype"] if matches else None,
                "findmntRc": failure.return_code, "reason": failure.signal_name}
    if findmnt.returncode == 1:
        if not findmnt.stdout.strip():
            if not matches:
                return {"mounted": False, "sourceMatches": False, "fstype": None,
                        "findmntRc": findmnt.returncode, "findmntAbsent": True}
            return {"mounted": True, "sourceMatches": False, "fstype": matches[0]["fstype"],
                    "findmntRc": findmnt.returncode, "reason": "findmnt-command-failed"}
        try:
            absent = json.loads(findmnt.stdout.decode("utf-8"))["filesystems"]
            if not isinstance(absent, list):
                raise ValueError("filesystems")
        except (UnicodeError, json.JSONDecodeError, ValueError, KeyError, TypeError):
            return {"mounted": True, "sourceMatches": False,
                    "fstype": matches[0]["fstype"] if matches else None,
                    "findmntRc": findmnt.returncode, "reason": "findmnt-readback-invalid"}
        if not absent:
            if not matches:
                return {"mounted": False, "sourceMatches": False, "fstype": None,
                        "findmntRc": findmnt.returncode, "findmntAbsent": True}
            return {"mounted": True, "sourceMatches": False, "fstype": matches[0]["fstype"],
                    "findmntRc": findmnt.returncode, "reason": "mountinfo-findmnt-disagree"}
        return {"mounted": True, "sourceMatches": False,
                "fstype": matches[0]["fstype"] if matches else None,
                "findmntRc": findmnt.returncode, "reason": "findmnt-command-failed"}
    if findmnt.returncode != 0:
        return {"mounted": True, "sourceMatches": False,
                "fstype": matches[0]["fstype"] if matches else None,
                "findmntRc": findmnt.returncode, "reason": "findmnt-command-failed"}
    try:
        decoded = json.loads(findmnt.stdout.decode("utf-8"))
        filesystems = decoded["filesystems"]
        if not isinstance(filesystems, list):
            raise ValueError("filesystems")
        if not filesystems and not matches:
            return {"mounted": False, "sourceMatches": False, "fstype": None,
                    "findmntRc": findmnt.returncode, "findmntAbsent": True}
        if len(filesystems) != 1 or not isinstance(filesystems[0], dict):
            raise ValueError("findmnt-row-count")
        row = filesystems[0]
        source, fstype, findmnt_identity, target = (row[key] for key in ("source", "fstype", "maj:min", "target"))
        if not all(isinstance(value, str) for value in (source, fstype, findmnt_identity, target)):
            raise ValueError("findmnt-field-type")
        if not _IDENTITY.fullmatch(findmnt_identity):
            raise ValueError("findmnt-identity")
    except (UnicodeError, json.JSONDecodeError, ValueError, KeyError, TypeError):
        return {"mounted": True, "sourceMatches": False,
                "fstype": matches[0]["fstype"] if matches else None,
                "findmntRc": findmnt.returncode, "reason": "findmnt-readback-invalid"}
    if len(matches) != 1:
        return {"mounted": True, "sourceMatches": False, "fstype": fstype,
                "target": target, "findmntSource": source, "findmntIdentity": findmnt_identity,
                "findmntRc": findmnt.returncode, "reason": "mountinfo-findmnt-disagree"}
    try:
        mapper_identity = _device_identity(f"/dev/mapper/{info['mapper']}", "mount-readback")
        source_identity = _device_identity(source, "mount-readback")
        mount_source_identity = _device_identity(matches[0]["source"], "mount-readback")
        stat_identity = _stat_path_identity(mountpoint, "mount-readback")
    except Refusal as failure:
        return {"mounted": True, "sourceMatches": False, "fstype": fstype,
                "findmntSource": source, "findmntIdentity": findmnt_identity,
                "findmntRc": findmnt.returncode, "reason": failure.signal_name,
                "readbackRc": failure.return_code}
    identity_matches = (matches[0]["dev"] == mapper_identity == stat_identity
                        and source_identity == mapper_identity
                        and mount_source_identity == mapper_identity
                        and findmnt_identity == mapper_identity)
    target_matches = target == mountpoint and matches[0]["target"] == mountpoint
    filesystem_matches = fstype == "xfs" and matches[0]["fstype"] == "xfs"
    source_matches = identity_matches and target_matches and filesystem_matches
    return {
        "mounted": True, "sourceMatches": source_matches,
        "mountinfoIdentity": matches[0]["dev"], "statIdentity": stat_identity,
        "findmntIdentity": findmnt_identity, "findmntSource": source,
        "mountinfoSourceIdentity": mount_source_identity,
        "findmntRc": findmnt.returncode, "findmntMatches": source_matches,
        "fstype": fstype, "target": target, "mountinfoFstype": matches[0]["fstype"],
    }


def _vault_is_mounted(receipt: dict[str, Any]) -> None:
    entries = _mountinfo()
    entry = _mount_for_target(entries, "/vault")
    if entry is None:
        _fail(receipt, "agathodaimon-nas-vault-not-mounted", "vault-mount-preflight",
              mounted=False)
    _record(receipt, "vault-mount-preflight", True, mounted=True,
            filesystem=entry["fstype"])


def _unit_declares_mountpoint(text: str, mountpoint: str) -> bool:
    conditions: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if "=" not in stripped:
            continue
        key, value = (part.strip() for part in stripped.split("=", 1))
        if key != "ConditionPathIsMountPoint":
            continue
        if not value:
            conditions.clear()
        else:
            conditions.append(value)
    return mountpoint in conditions


def _read_regular_nofollow(path: str, maximum: int = 1024 * 1024) -> tuple[bytes, os.stat_result]:
    path = str(runtime_path(path))
    parts = Path(path).parts
    if not Path(path).is_absolute() or any(part in {".", ".."} for part in parts):
        raise OSError("unsafe-path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open("/", dir_flags)
    file_fd: int | None = None
    try:
        for part in parts[1:-1]:
            next_fd = os.open(part, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=fd)
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise OSError("not-bounded-regular-file")
        chunks: list[bytes] = []
        size = 0
        while size <= maximum:
            chunk = os.read(file_fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > maximum:
            raise OSError("file-too-large")
        return b"".join(chunks), metadata
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(fd)


def _observe_mount_and_mapper(receipt: dict[str, Any], info: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    mapper = _mapper_state(receipt, info)
    mount = _mount_readback(info)
    receipt["mapperReadback"] = dict(mapper)
    receipt["mountReadback"] = dict(mount)
    _record(receipt, "mount-readback", bool(mount.get("mounted") and mount.get("sourceMatches")
            and mount.get("fstype") == "xfs"), **mount)
    return mapper, mount


def _observed_holder_info(receipt: dict[str, Any], info: dict[str, str]) -> dict[str, str]:
    """Resolve the sole mapper holding the exact role partition, not its unit."""
    partition_identity = _device_identity(info["partition"], "partition-holder-readback")
    holders = _list_holders(partition_identity)
    if len(holders) > 1:
        _fail(receipt, "agathodaimon-nas-partition-holder-ambiguous", "partition-holder-readback", holders=holders)
    resolved = dict(info)
    if not holders:
        _record(receipt, "partition-holder-readback", True, holders=[])
        return resolved
    holder_path = _safe_resolve(runtime_path(SYS_DEV_BLOCK) / partition_identity / "holders" / holders[0],
                                "partition-holder-readback")
    holder_identity = _sysfs_dev(holder_path)
    if _direct_slaves(holder_identity) != {partition_identity}:
        _fail(receipt, "agathodaimon-nas-mapper-backing-mismatch", "partition-holder-readback", holder=holders[0])
    try:
        name = (holder_path / "dm" / "name").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        _fail(receipt, "agathodaimon-nas-holder-unobservable", "partition-holder-readback", holder=holders[0])
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", name):
        _fail(receipt, "agathodaimon-nas-holder-invalid", "partition-holder-readback")
    resolved["mapper"] = name
    observed = _mapper_state(receipt, resolved)
    if observed.get("identity") != holder_identity or observed.get("backingMatches") is not True:
        _fail(receipt, "agathodaimon-nas-mapper-backing-mismatch", "partition-holder-readback", holder=holders[0])
    _record(receipt, "partition-holder-readback", True, mapper=name, identity=holder_identity)
    return resolved
