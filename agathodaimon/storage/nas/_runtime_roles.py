"""Open, attach, and detach operations for fixed NAS roles."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from agathodaimon.lib.keyman_export.index import (
    export_key,
    EXPORT_LOCK_TIMEOUT,
    KeymanExportError,
    MISSING_KEY,
)

from ._runtime_core import (
    _fail,
    guarded_drive,
    _record,
    Refusal,
    _require_root,
    _run,
    runtime_path,
    _safe_step,
    _scratch_root,
)
from ._runtime_devices import (
    _device_identity,
    _list_holders,
    _mount_for_target,
    _mountinfo,
    _role_info,
    role_partition,
    _sysfs_block_name,
)
from ._runtime_mounts import (
    CRYPTSETUP,
    _mapper_state,
    _mount_readback,
    _observe_mount_and_mapper,
    _observed_holder_info,
    _stale_mapper_identity,
    _vault_is_mounted,
    _xfs_is_shutdown,
)
from ._runtime_services import (
    _list_enabled_nas_services,
    _observe_nas_services,
    _start_nas_services,
    _stop_service,
)
from agathodaimon._nidus.receipt_fields import nullable_signal

KEYMAN_EXPORTER = "/vault/keyman/keyman"
_STALE_BACKING_SIGNALS = {
    "agathodaimon-nas-mapper-backing-unobservable",
    "agathodaimon-nas-mapper-backing-mismatch",
}


def _attach_failure(receipt: dict[str, Any], failure: Refusal) -> Refusal:
    if not receipt.get("steps") or receipt["steps"][-1].get("step") != failure.step:
        _record(receipt, failure.step, False, rc=failure.return_code)
    receipt["ok"] = False
    receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
    receipt["failedStep"] = _safe_step(failure.step)
    if failure.return_code is not None:
        receipt["returnCode"] = failure.return_code
    failure.receipt = receipt
    return failure


def _share_step(receipt: dict[str, Any], role: str, *, exclude_role: bool,
                expect: str | None, step: str, signal: str) -> None:
    info = _role_info(role)
    share, mountpoint = info["key"], info["mountpoint"]
    cause = None
    failed = False
    try:
        from agathodaimon.storage.drive import _shares
        result = _shares.rebuild(exclude_mountpoints=(mountpoint,) if exclude_role else ())
    except Exception as error:
        cause = error.signal_name if isinstance(error, Refusal) else "rebuild-raised"
        result = None
        failed = True
    if (not failed and role == "backup" and isinstance(result, dict)
            and result.get("ok") is False
            and nullable_signal(result.get("first_missing_signal")) == "agathodaimon-drive-shares-smb-conf-unavailable"):
        receipt["shareStep"] = {
            "ok": True, "role": role, "share": share, "step": step,
            "action": "skipped-no-samba", "served": False, "written": False,
            "reloaded": False, "shares": [],
        }
        receipt["shares"] = []
        _record(receipt, step, True, served=False, written=False, reloaded=False, skipped="no-samba")
        return
    if not failed and (not isinstance(result, dict) or result.get("ok") is not True):
        cause = nullable_signal(result.get("first_missing_signal")) if isinstance(result, dict) else "rebuild-raised"
        failed = True
    served = written = reloaded = False
    shares = []
    if not failed and isinstance(result, dict):
        try:
            served = result["includedBySmbConf"] is True
            shares = result["shares"]
            names = [item["name"] for item in shares]
            written = result["changed"] is True
            reloaded = result["reloaded"] is True
        except (KeyError, TypeError):
            cause, failed = "rebuild-raised", True
        else:
            if served and expect == "shared" and share not in names:
                cause, failed = "role-not-in-shares", True
            elif served and expect == "unshared" and share in names:
                cause, failed = "role-still-shared", True
    if failed:
        receipt["shareStep"] = {"ok": False, "role": role, "share": share,
                                "step": step, "cause": cause}
        receipt["shares"] = []
        _fail(receipt, signal, step, cause=cause)
    receipt["shareStep"] = {
        "ok": True, "role": role, "share": share, "step": step,
        "action": "rebuilt-without-role" if exclude_role else "rebuilt-with-role",
        "served": served, "written": written, "reloaded": reloaded, "shares": shares,
    }
    receipt["shares"] = shares if served else []
    _record(receipt, step, True, served=served, written=written, reloaded=reloaded)


def _receipt(role: str | None) -> dict[str, Any]:
    return {
        "ok": False, "first_missing_signal": "agathodaimon-nas-not-complete",
        "role": role, "partlabel": None, "partition": None, "mapper": None,
        "mountpoint": None, "steps": [], "unitsStarted": [], "unitStatesBefore": {},
        "services": [], "servicesStarted": [], "servicesNotRunning": [],
        "mapperReadback": None, "mountReadback": None, "shareStep": None, "shares": [],
        "alreadyOpen": False, "alreadyMounted": False, "servicesStopped": [], "unitsStopped": [],
    }


def _info_for(role: str, partition: str) -> dict[str, str]:
    info = dict(_role_info(role))
    info["partition"] = partition
    return info


def _teardown_stale_role(receipt: dict[str, Any], role: str, mapper: str, mountpoint: str,
                         proof: tuple[str, str], partition_id: str | None) -> None:
    """Under drive_guard, dismantle only the verified stale mapper and its XFS mount."""
    identity, _uuid = proof

    def verify_mapper() -> None:
        if _stale_mapper_identity(mapper, partition_id) != proof:
            _fail(receipt, "agathodaimon-nas-mapper-backing-mismatch", "stale-teardown-preflight")

    def role_mount() -> dict[str, str] | None:
        entries = _mountinfo()
        mounted = _mount_for_target(entries, mountpoint)
        nested = [row["target"] for row in entries if row["target"].startswith(mountpoint + "/")]
        if nested or any(row["dev"] == identity and row["target"] != mountpoint for row in entries):
            _fail(receipt, "agathodaimon-nas-mount-busy", "stale-mount-preflight", nestedMounts=nested)
        if mounted is not None and (mounted["dev"] != identity or mounted["fstype"] != "xfs"
                                    or mounted["root"] != "/"):
            _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "stale-mount-preflight")
        return mounted

    verify_mapper()
    before = role_mount()
    receipt["mapperReadbackBefore"] = {"exists": True, "backingMatches": False, "identity": identity}
    if before is not None:
        receipt["mountReadbackBefore"] = {"mounted": True, "sourceMatches": True, "fstype": "xfs",
                                          "mountinfoIdentity": identity, "target": mountpoint}
    _record(receipt, "stale-teardown-start", True, mapper=mapper, identity=identity, mountpoint=mountpoint)
    for service in _list_enabled_nas_services(receipt, mountpoint):
        if service["enabled"] or service["activeBefore"]:
            _stop_service(receipt, service["unit"])
    _share_step(receipt, role, exclude_role=True, expect="unshared", step="share-detach",
                signal="agathodaimon-nas-share-rebuild-failed")

    verify_mapper()
    if role_mount() != before:
        _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "stale-mount-preflight")
    lazy = False
    if before is not None:
        unmount = _run(["/usr/bin/umount", mountpoint], step="stale-mount-stop", timeout=180)
        _record(receipt, "stale-mount-stop", unmount.returncode == 0, rc=unmount.returncode)
        if unmount.returncode != 0:
            verify_mapper()
            if role_mount() != before or not _xfs_is_shutdown(mountpoint, identity):
                raise Refusal("agathodaimon-nas-mount-busy", "stale-mount-stop", unmount.returncode, receipt)
            verify_mapper()
            if role_mount() != before:
                _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "stale-mount-preflight")
            lazy = True
            unmount = _run(["/usr/bin/umount", "-l", mountpoint], step="stale-mount-stop-lazy", timeout=180)
            _record(receipt, "stale-mount-stop-lazy", unmount.returncode == 0, rc=unmount.returncode)
            if unmount.returncode != 0:
                raise Refusal("agathodaimon-nas-mount-busy", "stale-mount-stop-lazy", unmount.returncode, receipt)
    if role_mount() is not None:
        _fail(receipt, "agathodaimon-nas-mount-busy", "mount-absent-readback")
    receipt["mountReadback"] = {"mounted": False, "sourceMatches": False, "fstype": None}
    verify_mapper()
    close = _run([CRYPTSETUP, "close", mapper], step="stale-opener-stop", timeout=180)
    _record(receipt, "stale-opener-stop", close.returncode == 0, rc=close.returncode)
    if close.returncode != 0:
        raise Refusal("agathodaimon-nas-mapper-busy", "stale-opener-stop", close.returncode, receipt)
    try:
        os.lstat(runtime_path(f"/dev/mapper/{mapper}"))
    except FileNotFoundError:
        pass
    except OSError:
        _fail(receipt, "agathodaimon-nas-mapper-readback-failed", "mapper-absent-readback")
    else:
        _fail(receipt, "agathodaimon-nas-mapper-busy", "mapper-absent-readback")
    receipt["mapperReadback"] = {"exists": False, "backingMatches": False}
    _record(receipt, "stale-teardown", True, mapper=mapper, mountpoint=mountpoint, lazy=lazy,
            mountAbsent=True, mapperAbsent=True)


@guarded_drive
def attach_role(role: str, *, start_services: bool = True,
                after_mount_verified: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    """Attach one fixed role; an existing mount rebuilds only differing shares."""
    receipt = _receipt(role if isinstance(role, str) else None)
    try:
        _require_root(receipt)
        info = _role_info(role)
        receipt.update(partlabel=info["partlabel"], mapper=info["mapper"], mountpoint=info["mountpoint"])
        _vault_is_mounted(receipt)
        partition = role_partition(role)
        receipt["partition"] = partition
        runtime_info = _observed_holder_info(receipt, _info_for(role, partition))
        receipt["mapper"] = runtime_info["mapper"]

        current_mount = _mount_for_target(_mountinfo(), info["mountpoint"])
        nested_mounts = [entry["target"] for entry in _mountinfo()
                         if entry["target"].startswith(info["mountpoint"].rstrip("/") + "/")]
        if nested_mounts:
            _fail(receipt, "agathodaimon-nas-mountpoint-busy", "mount-preflight",
                  nestedMounts=nested_mounts)
        target_identity = None
        try:
            if current_mount is not None:
                mapper_before, mount = _observe_mount_and_mapper(receipt, runtime_info)
            else:
                target_identity = _device_identity(partition, "partition-readback")
                mapper_before = _mapper_state(receipt, runtime_info)
        except Refusal as failure:
            if (failure.signal_name not in _STALE_BACKING_SIGNALS
                    or runtime_info["mapper"] != info["mapper"]):
                raise
            target_identity = _device_identity(partition, "partition-readback")
            proof = _stale_mapper_identity(info["mapper"], target_identity)
            if proof is None or _list_holders(target_identity):
                raise
            luks = _run([CRYPTSETUP, "isLuks", "--", partition],
                        step="luks-readback", suppress_output=True)
            if luks.returncode != 0:
                _fail(receipt, "agathodaimon-nas-luks-required", "luks-readback", luks.returncode, isLuks=False)
            if (_device_identity(role_partition(role), "partition-readback") != target_identity
                    or _list_holders(target_identity)):
                _fail(receipt, "agathodaimon-nas-partition-identity-mismatch", "stale-teardown-preflight")
            _teardown_stale_role(receipt, role, info["mapper"], info["mountpoint"], proof, target_identity)
            current_mount = None
            mapper_before = _mapper_state(receipt, runtime_info)
        if current_mount is not None:
            if (mapper_before.get("exists") is not True or mapper_before.get("backingMatches") is not True
                    or mount.get("mounted") is not True or mount.get("sourceMatches") is not True
                    or mount.get("fstype") != "xfs"):
                raise Refusal("agathodaimon-nas-mounted-state-mismatch", "mount-readback", receipt=receipt)
            _share_step(receipt, role, exclude_role=False, expect="shared", step="share-attach",
                        signal="agathodaimon-nas-share-rebuild-failed")
            services = _list_enabled_nas_services(receipt, info["mountpoint"])
            receipt["services"] = [dict(service) for service in services]
            receipt["servicesStarted"] = []
            runtime_info = {**runtime_info, "services": services, "servicesStarted": receipt["servicesStarted"]}
            _observe_nas_services(receipt, runtime_info, track_started=False)
            receipt["alreadyMounted"] = True
            receipt["ok"] = True
            receipt["first_missing_signal"] = None
            _record(receipt, "attach-noop", True, alreadyMounted=True,
                    startStopAttempted=False, mapperMatches=True, xfs=True)
            return receipt
        expected_holders = {_sysfs_block_name(mapper_before["identity"])} if mapper_before.get("exists") else set()
        holders = _list_holders(target_identity)
        foreign_holders = [name for name in holders if name not in expected_holders]
        if foreign_holders:
            _fail(receipt, "agathodaimon-nas-partition-held-by-foreign-device", "partition-holder-preflight",
                  partitionIdentity=target_identity, holders=foreign_holders)
        services = _list_enabled_nas_services(receipt, info["mountpoint"])
        receipt["unitsStarted"] = []
        receipt["servicesStarted"] = []
        runtime_info = {**runtime_info, "services": services, "servicesStarted": receipt["servicesStarted"]}

        if mapper_before.get("exists"):
            receipt["mapperReadback"] = dict(mapper_before)
        else:
            try:
                opened = open_role(role)
            except Refusal as failure:
                if isinstance(failure.receipt, dict):
                    nested = failure.receipt
                    receipt["alreadyOpen"] = nested.get("alreadyOpen", False)
                    receipt["mapperReadback"] = nested.get("mapperReadback")
                    receipt["steps"].extend(nested.get("steps", []))
                raise
            receipt["alreadyOpen"] = opened.get("alreadyOpen", False)
            receipt["mapperReadback"] = opened.get("mapperReadback")
            receipt["steps"].extend(opened.get("steps", []))
            runtime_info = {**runtime_info, "mapper": info["mapper"]}
        receipt["directMountAttempted"] = True
        start_result = _run(["/usr/bin/mount", "-t", "xfs",
                             f"/dev/mapper/{runtime_info['mapper']}", info["mountpoint"]],
                            step="mount-start", timeout=180)
        _record(receipt, "mount-start", start_result.returncode == 0,
                rc=start_result.returncode, target=info["mountpoint"], mapper=runtime_info["mapper"])
        if start_result.returncode != 0:
            raise Refusal("agathodaimon-nas-mount-start-failed", "mount-start", start_result.returncode, receipt)
        receipt["directMountStarted"] = True
        mapper, mount = _observe_mount_and_mapper(receipt, runtime_info)
        if (mapper.get("exists") is not True or mapper.get("backingMatches") is not True
                or mount.get("mounted") is not True or mount.get("sourceMatches") is not True
                or mount.get("fstype") != "xfs"):
            raise Refusal("agathodaimon-nas-mount-readback-mismatch", "mount-readback", receipt=receipt)
        _share_step(receipt, role, exclude_role=False, expect="shared", step="share-attach",
                    signal="agathodaimon-nas-share-rebuild-failed")
        receipt["alreadyMounted"] = False
        if after_mount_verified is not None:
            after_mount_verified(receipt)
        if start_services:
            _start_nas_services(receipt, runtime_info)
        else:
            _observe_nas_services(receipt, runtime_info)
        receipt["servicesStarted"] = list(runtime_info.get("servicesStarted", []))
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        _record(receipt, "attach-complete", True, servicesStarted=list(receipt["servicesStarted"]),
                unitsStarted=list(receipt["unitsStarted"]))
        return receipt
    except Refusal as failure:
        raise _attach_failure(receipt, failure) from None
    except Exception:
        failure = Refusal("agathodaimon-nas-attach-aborted", "attach")
        raise _attach_failure(receipt, failure) from None


def key_record_for_role(role: str) -> str:
    """Select the existing role record without reading its secret material."""
    key_name = _role_info(role)["key"]
    if role == "backup":
        try:
            os.lstat(runtime_path("/vault/.keys/nas_backup.key"))
        except FileNotFoundError:
            return "nas"
        except OSError:
            raise Refusal("agathodaimon-nas-key-unobservable", "key-preflight") from None
    return key_name


def _export_for_role(role: str, scratch: Path | None) -> bytearray:
    key_name = key_record_for_role(role)
    exporter = (None if scratch is None else
                str(runtime_path("/bin/" + os.path.basename(KEYMAN_EXPORTER))))
    try:
        if exporter is None:
            return export_key(key_name)
        return export_key(key_name, scratch_root=str(scratch), exporter=exporter)
    except KeymanExportError as failure:
        if role != "backup" or key_name != "nas_backup" or failure.signal != MISSING_KEY:
            raise
        if exporter is None:
            return export_key("nas")
        return export_key("nas", scratch_root=str(scratch), exporter=exporter)


@guarded_drive
def open_role(role: str) -> dict[str, Any]:
    """Open only the canonical mapper; never attach, mount, or start dependents."""
    receipt = _receipt(role if isinstance(role, str) else None)
    material: bytearray | None = None
    try:
        _require_root(receipt)
        info = _role_info(role)
        receipt.update(partlabel=info["partlabel"], mapper=info["mapper"])
        _vault_is_mounted(receipt)
        partition = role_partition(role)
        receipt["partition"] = partition
        runtime_info = _info_for(role, partition)
        partition_identity = _device_identity(partition, "partition-readback")
        result = _run([CRYPTSETUP, "isLuks", "--", partition],
                      step="luks-readback", suppress_output=True)
        if result.returncode != 0:
            _fail(receipt, "agathodaimon-nas-luks-required", "luks-readback", result.returncode,
                  isLuks=False)
        _record(receipt, "luks-readback", True, isLuks=True)
        try:
            current = _mapper_state(receipt, runtime_info)
        except Refusal:
            for observation in reversed(receipt.get("steps", [])):
                if isinstance(observation, dict) and observation.get("step") == "mapper-readback":
                    readback = observation.get("readback")
                    if isinstance(readback, dict):
                        receipt["mapperReadback"] = dict(readback)
                    break
            raise
        if current.get("exists") is True:
            receipt["mapperReadback"] = dict(current)
            if current.get("backingMatches") is not True:
                raise Refusal("agathodaimon-nas-mapper-backing-mismatch", "mapper-readback",
                              receipt=receipt)
        expected_holders = {_sysfs_block_name(current["identity"])} if current.get("exists") else set()
        holders = _list_holders(partition_identity)
        foreign_holders = [name for name in holders if name not in expected_holders]
        if foreign_holders:
            _fail(receipt, "agathodaimon-nas-partition-held-by-foreign-device", "partition-holder-preflight",
                  partitionIdentity=partition_identity, holders=foreign_holders)
        if current.get("exists") is True:
            receipt["alreadyOpen"] = True
            receipt["ok"] = True
            receipt["first_missing_signal"] = None
            _record(receipt, "open-noop", True, **current, alreadyOpen=True,
                    mountAttempted=False, servicesAttempted=False)
            return receipt

        scratch = _scratch_root()
        try:
            material = _export_for_role(role, scratch)
        except KeymanExportError as failure:
            if failure.signal == MISSING_KEY:
                signal_name = "agathodaimon-nas-key-export-missing"
            elif failure.signal == EXPORT_LOCK_TIMEOUT:
                signal_name = "agathodaimon-nas-key-export-lock-timeout"
            else:
                signal_name = "agathodaimon-nas-key-export-failed"
            _fail(receipt, signal_name, "key-export", failure.return_code,
                  observed=failure.signal)
        _record(receipt, "key-export", True, present=True, bytes=len(material))
        command = _run([CRYPTSETUP, "open", "--key-file", "-", "--", partition, info["mapper"]],
                       input_data=material, timeout=120, step="cryptsetup-open",
                       suppress_output=True)
        mapper_state = _mapper_state(receipt, runtime_info)
        receipt["mapperReadback"] = dict(mapper_state)
        _record(receipt, "cryptsetup-open", command.returncode == 0
                and mapper_state.get("exists") is True and mapper_state.get("backingMatches") is True,
                rc=command.returncode, mapper=info["mapper"], **mapper_state)
        if command.returncode == 2 and mapper_state.get("exists") is not True:
            raise Refusal("agathodaimon-nas-key-rejected", "cryptsetup-open",
                          command.returncode, receipt)
        if (command.returncode != 0 or mapper_state.get("exists") is not True
                or mapper_state.get("backingMatches") is not True):
            raise Refusal("agathodaimon-nas-mapper-open-failed", "cryptsetup-open",
                          command.returncode, receipt)
        receipt["alreadyOpen"] = False
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        return receipt
    except Refusal as failure:
        raise _attach_failure(receipt, failure) from None
    except Exception:
        failure = Refusal("agathodaimon-nas-open-aborted", "open")
        raise _attach_failure(receipt, failure) from None
    finally:
        if material is not None:
            for index in range(len(material)):
                material[index] = 0


@guarded_drive
def detach_role(role: str) -> dict[str, Any]:
    """Stop dependent services and unmount and close the observed mapper."""
    receipt = _receipt(role if isinstance(role, str) else None)
    receipt["servicesStopped"] = []
    receipt["unitsStopped"] = []
    share_removed = False

    def complete() -> dict[str, Any]:
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        _record(receipt, "detach-complete", True,
                servicesStopped=list(receipt["servicesStopped"]),
                unitsStopped=list(receipt["unitsStopped"]))
        return receipt

    def restore_share() -> None:
        try:
            _share_step(receipt, role, exclude_role=False, expect=None, step="share-restore",
                        signal="agathodaimon-nas-share-restore-failed")
        except Refusal:
            receipt["shareStep"]["restored"] = False
            receipt["shareStep"]["signal"] = "agathodaimon-nas-share-restore-unconfirmed"
            return
        except Exception:
            receipt["shareStep"] = {"ok": False, "role": role, "step": "share-restore",
                                    "cause": "rebuild-raised", "restored": False,
                                    "signal": "agathodaimon-nas-share-restore-unconfirmed"}
            receipt["shares"] = []
            return
        try:
            info = _role_info(role)
            mounted = _mount_for_target(_mountinfo(), info["mountpoint"]) is not None
            present = any(item["name"] == info["key"] for item in receipt["shareStep"]["shares"])
        except Exception:
            receipt["shareStep"]["restored"] = False
            receipt["shareStep"]["signal"] = "agathodaimon-nas-share-restore-unconfirmed"
            return
        receipt["shareStep"]["restored"] = not mounted or present
        if not receipt["shareStep"]["restored"]:
            receipt["shareStep"]["signal"] = "agathodaimon-nas-share-restore-unconfirmed"

    try:
        _require_root(receipt)
        info = _role_info(role)
        receipt.update(partlabel=info["partlabel"], mapper=info["mapper"], mountpoint=info["mountpoint"])
        try:
            partition = role_partition(role)
        except Refusal as failure:
            if failure.signal_name != "agathodaimon-nas-partlabel-absent":
                raise
            proof = _stale_mapper_identity(info["mapper"], None)
            if proof is None:
                raise
            _teardown_stale_role(receipt, role, info["mapper"], info["mountpoint"], proof, None)
            return complete()
        receipt["partition"] = partition
        runtime_info = _observed_holder_info(receipt, _info_for(role, partition))
        receipt["mapper"] = runtime_info["mapper"]
        try:
            mapper_state = _mapper_state(receipt, runtime_info)
        except Refusal as failure:
            if (failure.signal_name not in _STALE_BACKING_SIGNALS
                    or runtime_info["mapper"] != info["mapper"]):
                raise
            partition_id = _device_identity(partition, "partition-readback")
            proof = _stale_mapper_identity(info["mapper"], partition_id)
            if proof is None or _list_holders(partition_id):
                raise
            _teardown_stale_role(receipt, role, info["mapper"], info["mountpoint"], proof, partition_id)
            return complete()
        receipt["mapperReadback"] = dict(mapper_state)
        receipt["mapperReadbackBefore"] = dict(mapper_state)
        mapper_exists = mapper_state.get("exists") is True

        current_mount = _mount_for_target(_mountinfo(), info["mountpoint"])
        mount = _mount_readback(runtime_info)
        receipt["mountReadback"] = dict(mount)
        if current_mount is not None:
            receipt["mountReadbackBefore"] = dict(mount)
            if (not mount.get("mounted") or not mount.get("sourceMatches")
                    or mount.get("fstype") != "xfs"):
                _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "mount-preflight",
                      mounted=True, sourceMatches=mount.get("sourceMatches"),
                      filesystem=mount.get("fstype"))
        elif mount.get("mounted") is not False or mount.get("findmntAbsent") is not True:
            _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "mount-preflight",
                  mounted=mount.get("mounted"), findmntAbsent=mount.get("findmntAbsent"))
        services = _list_enabled_nas_services(receipt, info["mountpoint"])
        receipt["services"] = [dict(service) for service in services]
        for service in services:
            _stop_service(receipt, service["unit"])

        nested_before = [entry["target"] for entry in _mountinfo()
                         if entry["target"].startswith(info["mountpoint"].rstrip("/") + "/")]
        if nested_before:
            _fail(receipt, "agathodaimon-nas-mount-busy", "mount-stop", nestedMounts=nested_before)
        share_removed = True
        _share_step(receipt, role, exclude_role=True, expect="unshared", step="share-detach",
                    signal="agathodaimon-nas-share-rebuild-failed")
        if current_mount is not None:
            current_info = _observed_holder_info(receipt, _info_for(role, role_partition(role)))
            if (current_info["mapper"] != runtime_info["mapper"]
                    or _mount_readback(current_info).get("sourceMatches") is not True):
                _fail(receipt, "agathodaimon-nas-mounted-state-mismatch", "mount-preflight")
            unmount = _run(["/usr/bin/umount", info["mountpoint"]], step="mount-stop", timeout=180)
            _record(receipt, "mount-stop", unmount.returncode == 0, rc=unmount.returncode,
                    mountpoint=info["mountpoint"])
            if unmount.returncode != 0:
                raise Refusal("agathodaimon-nas-mount-busy", "mount-stop", unmount.returncode, receipt)
        after_mount = _mount_for_target(_mountinfo(), info["mountpoint"])
        nested = [entry["target"] for entry in _mountinfo()
                  if entry["target"].startswith(info["mountpoint"].rstrip("/") + "/")]
        final_mount = _mount_readback(runtime_info)
        receipt["mountReadback"] = dict(final_mount)
        if (after_mount is not None or nested or final_mount.get("mounted") is not False
                or final_mount.get("findmntAbsent") is not True):
            _fail(receipt, "agathodaimon-nas-mount-busy", "mount-absent-readback",
                  mounted=after_mount is not None or final_mount.get("mounted") is True,
                  nestedMounts=nested, findmntAbsent=final_mount.get("findmntAbsent"))
        _record(receipt, "mount-absent-readback", True, mounted=False, nestedMountCount=0,
                findmntAbsent=True)
        share_removed = False

        if mapper_exists:
            if _device_identity(role_partition(role), "partition-readback") != _device_identity(partition, "partition-readback"):
                _fail(receipt, "agathodaimon-nas-partition-identity-mismatch", "opener-stop")
            current_info = _observed_holder_info(receipt, _info_for(role, partition))
            current_state = _mapper_state(receipt, current_info)
            if (current_info["mapper"] != runtime_info["mapper"]
                    or current_state.get("identity") != mapper_state.get("identity")):
                _fail(receipt, "agathodaimon-nas-mapper-backing-mismatch", "opener-stop")
            close = _run([CRYPTSETUP, "close", runtime_info["mapper"]], step="opener-stop", timeout=180)
            _record(receipt, "opener-stop", close.returncode == 0, mapper=runtime_info["mapper"], rc=close.returncode)
            if close.returncode != 0:
                raise Refusal("agathodaimon-nas-mapper-busy", "opener-stop", close.returncode, receipt)
        try:
            os.lstat(runtime_path(f"/dev/mapper/{runtime_info['mapper']}"))
        except FileNotFoundError:
            mapper_absent = True
        except OSError:
            _fail(receipt, "agathodaimon-nas-mapper-readback-failed", "mapper-absent-readback")
        else:
            mapper_absent = False
        _record(receipt, "mapper-absent-readback", mapper_absent,
                mapper=runtime_info["mapper"], absent=mapper_absent)
        if not mapper_absent:
            raise Refusal("agathodaimon-nas-mapper-busy", "mapper-absent-readback", receipt=receipt)
        receipt["mapperReadback"] = {"exists": False, "backingMatches": False}
        return complete()
    except Refusal as failure:
        if share_removed:
            restore_share()
        raise _attach_failure(receipt, failure) from None
    except Exception:
        failure = Refusal("agathodaimon-nas-detach-aborted", "detach")
        if share_removed:
            restore_share()
        raise _attach_failure(receipt, failure) from None
