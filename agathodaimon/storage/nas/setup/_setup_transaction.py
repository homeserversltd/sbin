"""Locked NAS setup transaction and staged mutation entry points."""
from __future__ import annotations

import os
import re
import stat
from typing import Any

from agathodaimon._nidus.lock import acquire_fd, LockUnavailable
from agathodaimon.storage.nas.runtime import (
    attach_role,
    _device_identity,
    drive_guard,
    key_record_for_role,
    _list_enabled_nas_services,
    _mapper_state,
    _mount_readback,
    Refusal,
    ROLE,
    runtime_path,
)

from ._setup_permissions import _apply_permissions, _ensure_mountpoint_directory
from ._setup_portals import _seed_portal_layout
from ._setup_preflight import _partition_path, _preflight, _preflight_reobserve, _seat_info
from ._setup_provision import _cleanup_key, _create_key, _export_named_key, _format_span, _zero
from ._setup_rollback import _rollback, _rollback_receipt
from ._setup_support import _record, _safe_step
from agathodaimon._nidus.receipt_fields import nullable_signal

LOCK_PATH = "/run/lock/agathodaimon-nas-setup.lock"


def _merge_attach_receipt(receipt: dict[str, Any], info: dict[str, Any], attachment: Any) -> None:
    if not isinstance(attachment, dict):
        return
    info["directMountStarted"] = attachment.get("directMountStarted") is True
    before = attachment.get("unitStatesBefore")
    if isinstance(before, dict) and before:
        snapshot = {name: dict(value) for name, value in before.items()
                    if isinstance(name, str) and isinstance(value, dict)}
        info["unitStatesBefore"] = snapshot
        receipt["unitStatesBefore"] = {name: dict(value) for name, value in snapshot.items()}
    for field in ("mapperReadback", "mountReadback"):
        observation = attachment.get(field)
        if isinstance(observation, dict):
            info[field] = dict(observation)
    raw_units = attachment.get("unitsStarted")
    if isinstance(raw_units, list):
        started = list(info.get("unitsStarted", []))
        for unit in raw_units:
            if isinstance(unit, str) and unit not in started:
                started.append(unit)
        info["unitsStarted"] = started
    raw_services = attachment.get("servicesStarted")
    if isinstance(raw_services, list):
        started_services = list(info.get("servicesStarted", []))
        for unit in raw_services:
            if isinstance(unit, str) and unit not in started_services:
                started_services.append(unit)
        info["servicesStarted"] = started_services
    services = attachment.get("services")
    if isinstance(services, list):
        known_services = {item.get("unit") for item in info.get("services", [])
                          if isinstance(item, dict) and isinstance(item.get("unit"), str)}
        merged_services = list(info.get("services", []))
        for service in services:
            if (isinstance(service, dict) and isinstance(service.get("unit"), str)
                    and service["unit"] not in known_services):
                merged_services.append(dict(service))
                known_services.add(service["unit"])
        info["services"] = merged_services
    raw_not_running = attachment.get("servicesNotRunning")
    if isinstance(raw_not_running, list):
        steps = attachment.get("steps")
        census_complete = (isinstance(steps, list) and any(
            isinstance(step, dict) and step.get("step") == "service-census"
            and step.get("ok") is True for step in steps))
        merged_not_running = [] if census_complete else list(receipt.get("servicesNotRunning", []))
        if not census_complete and isinstance(steps, list):
            active_units = {
                readback.get("unit") for step in steps if isinstance(step, dict)
                and isinstance((readback := step.get("readback")), dict)
                and readback.get("state") == "active"
                and isinstance(readback.get("unit"), str)
            }
            merged_not_running = [
                item for item in merged_not_running
                if not isinstance(item, dict) or item.get("unit") not in active_units
            ]
        by_unit: dict[str, dict[str, Any]] = {}
        for item in merged_not_running:
            if isinstance(item, dict) and isinstance(item.get("unit"), str):
                by_unit[item["unit"]] = dict(item)
        for item in raw_not_running:
            if isinstance(item, dict) and isinstance(item.get("unit"), str):
                by_unit[item["unit"]] = dict(item)
        receipt["servicesNotRunning"] = list(by_unit.values())
    steps = attachment.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict) and isinstance(step.get("step"), str):
                receipt["steps"].append(dict(step))


def _seat_span(receipt: dict[str, Any], request: dict[str, Any], info: dict[str, Any],
               mutations: dict[str, Any], mapper: str) -> None:
    _ensure_mountpoint_directory(info["mountpoint"])
    mutations["mapperOpenAttempted"] = True
    mutations["mountAttempted"] = True

    def after_mount_verified(attachment_receipt: dict[str, Any]) -> None:
        created_partition_identity = info.get("createdPartitionIdentity")
        partition_identity = None
        partition_identity_error = None
        if isinstance(created_partition_identity, str):
            try:
                partition_identity = _device_identity(info["partition"], "portal-layout-partition-guard")
            except Refusal as failure:
                partition_identity_error = failure.signal_name

        mapper_readback = attachment_receipt.get("mapperReadback")
        mount_readback = attachment_receipt.get("mountReadback")
        started_units = attachment_receipt.get("unitsStarted")
        partition_matches = (isinstance(created_partition_identity, str)
                             and partition_identity == created_partition_identity)
        mapper_matches = (isinstance(mapper_readback, dict)
                          and mapper_readback.get("exists") is True
                          and mapper_readback.get("backingMatches") is True
                          and mapper_readback.get("backingIdentity") == created_partition_identity
                          and mapper_readback.get("expectedBackingIdentity") == created_partition_identity)
        mount_matches = (isinstance(mount_readback, dict)
                         and mount_readback.get("mounted") is True
                         and mount_readback.get("sourceMatches") is True
                         and mount_readback.get("fstype") == "xfs")
        transaction_mount = (attachment_receipt.get("alreadyMounted") is False
                             and attachment_receipt.get("directMountStarted") is True)
        okay = partition_matches and mapper_matches and mount_matches and transaction_mount
        if not isinstance(created_partition_identity, str):
            reason = "partition-identity-unavailable"
        elif not partition_matches:
            reason = partition_identity_error or "partition-identity-mismatch"
        elif not mapper_matches:
            reason = "mapper-backing-identity-mismatch"
        elif not mount_matches:
            reason = "mount-readback-mismatch"
        elif not transaction_mount:
            reason = "mount-not-transaction-owned"
        else:
            reason = "verified"
        _record(attachment_receipt, "portal-layout-attachment-guard", okay,
                reason=reason, createdPartitionIdentity=created_partition_identity,
                partitionIdentity=partition_identity,
                mapperBackingIdentity=(mapper_readback.get("backingIdentity")
                                       if isinstance(mapper_readback, dict) else None),
                mapperExpectedBackingIdentity=(mapper_readback.get("expectedBackingIdentity")
                                               if isinstance(mapper_readback, dict) else None),
                mapperBackingMatches=(mapper_readback.get("backingMatches")
                                      if isinstance(mapper_readback, dict) else None),
                mounted=(mount_readback.get("mounted") if isinstance(mount_readback, dict) else None),
                sourceMatches=(mount_readback.get("sourceMatches")
                               if isinstance(mount_readback, dict) else None),
                filesystem=(mount_readback.get("fstype") if isinstance(mount_readback, dict) else None),
                alreadyMounted=attachment_receipt.get("alreadyMounted"),
                mountUnitStarted=(info["mountUnit"] in started_units
                                  if isinstance(started_units, list) else False))
        if not okay:
            raise Refusal("agathodaimon-nas-portal-layout-attachment-guard-failed",
                          "portal-layout-attachment-guard", receipt=attachment_receipt)
        _apply_permissions(attachment_receipt, info)
        _seed_portal_layout(attachment_receipt, info)

    try:
        attachment = attach_role(request["role"], start_services=False,
                                 after_mount_verified=after_mount_verified)
    except Refusal as failure:
        _merge_attach_receipt(receipt, info, getattr(failure, "receipt", None))
        raise
    _merge_attach_receipt(receipt, info, attachment)
    started_units = attachment.get("unitsStarted")
    if (attachment.get("alreadyMounted") is not False
            or attachment.get("directMountStarted") is not True):
        raise Refusal("agathodaimon-nas-attach-not-transaction-owned", "mount-start")
    mapper_readback = attachment.get("mapperReadback")
    mount_readback = attachment.get("mountReadback")
    if not isinstance(mapper_readback, dict):
        mapper_readback = {}
    if not isinstance(mount_readback, dict):
        mount_readback = {}
    mapper_ok = mapper_readback.get("exists") is True and mapper_readback.get("backingMatches") is True
    if not mapper_ok:
        _record(receipt, "cryptsetup-open", False, rc=None, unit=info["openUnit"],
                mapper=mapper, **mapper_readback)
        raise Refusal("agathodaimon-nas-mapper-open-failed", "cryptsetup-open")
    mount_ok = bool(mount_readback.get("mounted") and mount_readback.get("sourceMatches")
                    and mount_readback.get("fstype") == "xfs")
    if not mount_ok:
        _record(receipt, "mount-readback", False, rc=None, **mount_readback)
        raise Refusal("agathodaimon-nas-mount-readback-mismatch", "mount-readback")

    _record(receipt, "transaction-complete", True, applications=len(info["config"]["applications"]),
            servicesStarted=[])


def _execute(receipt: dict[str, Any], request: dict[str, Any], info: dict[str, Any]) -> tuple[dict[str, Any] | None, bytearray]:
    key_identity = None
    material = bytearray()
    mutations = {"diskMutationAttempted": False, "mapperOpenAttempted": False, "mountAttempted": False}
    info["device"] = request["device"]
    info["unitsStarted"] = list(info.get("unitsStarted", []))
    info["servicesStarted"] = list(info.get("servicesStarted", []))
    info["mutations"] = mutations
    partition, device, mapper = info["partition"], request["device"], info["mapper"]
    info.update(_preflight_reobserve(receipt, request, info))
    material, key_identity = _create_key(receipt, info["serviceRole"], info)
    info["secretMaterial"] = material
    info.update(_preflight_reobserve(receipt, request, info))
    if key_identity is not None:
        info["createdKeyIdentity"] = key_identity

    _format_span(receipt, info, material, mutations, partition, device, mapper)

    _seat_span(receipt, request, info, mutations, mapper)
    return key_identity, material


def _perform(request: dict[str, Any]) -> dict[str, Any]:
    receipt: dict[str, Any] = {"ok": False, "first_missing_signal": "agathodaimon-nas-not-complete",
                               "role": request.get("role"), "device": request.get("device"), "partition": None,
                               "partlabel": None, "mapper": None, "mountpoint": None, "steps": [],
                               "servicesStarted": [], "servicesNotRunning": [],
                               "rolledBack": False, "rollbackSteps": []}
    lock_fd = None
    sync_guard = None
    sync_guard_entered = False
    info = None
    key_identity = None
    material = bytearray()
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        sync_guard = drive_guard()
        sync_guard.__enter__()
        sync_guard_entered = True
        _record(receipt, "sync-lock", True, acquired=True)
        try:
            lock_fd = os.open(runtime_path(LOCK_PATH), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0:
                raise OSError("unsafe-lock")
            acquire_fd(lock_fd, blocking=False)
        except (OSError, BlockingIOError, LockUnavailable):
            raise Refusal("agathodaimon-nas-transaction-lock-unavailable", "transaction-lock")
        _record(receipt, "transaction-lock", True, acquired=True)
        info = _preflight(receipt, request["device"], request["role"])
        receipt.update(partition=info["partition"], partlabel=info["partlabel"], mapper=info["mapper"], mountpoint=info["mountpoint"])
        key_identity, material = _execute(receipt, request, info)
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        receipt["servicesStarted"] = list(info["servicesStarted"])
        return receipt
    except Refusal as failure:
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if failure.return_code is not None:
            receipt["returnCode"] = failure.return_code
        if info is not None:
            receipt["servicesStarted"] = list(info.get("servicesStarted", []))
        if info is not None:
            key_identity = key_identity or info.get("createdKeyIdentity")
            if info.get("mutations", {}).get("diskMutationAttempted") or key_identity is not None:
                steps = _rollback_receipt(receipt, info, key_identity, info.get("mutations", {}),
                                          receipt["first_missing_signal"], failure.return_code)
                receipt["rollbackSteps"] = steps
                receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
        return receipt
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-transaction-aborted"
        receipt["failedStep"] = "transaction"
        if info is not None:
            receipt["servicesStarted"] = list(info.get("servicesStarted", []))
        if info is not None:
            key_identity = key_identity or info.get("createdKeyIdentity")
            if info.get("mutations", {}).get("diskMutationAttempted") or key_identity is not None:
                steps = _rollback_receipt(receipt, info, key_identity, info.get("mutations", {}), receipt["first_missing_signal"])
                receipt["rollbackSteps"] = steps
                receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
        return receipt
    finally:
        _zero(material)
        if info is not None:
            _zero(info.get("secretMaterial", bytearray()))
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if sync_guard_entered and sync_guard is not None:
            sync_guard.__exit__(None, None, None)


def key_create(request: dict[str, Any]) -> dict[str, Any]:
    receipt: dict[str, Any] = {"ok": False,
                               "first_missing_signal": "agathodaimon-nas-not-complete",
                               "role": request.get("role"), "device": request.get("device"),
                               "partition": None, "partlabel": None, "mapper": None, "mountpoint": None,
                               "steps": [], "servicesStarted": [], "servicesNotRunning": [],
                               "rolledBack": False, "rollbackSteps": [], "keyCreated": False,
                               "createdKeyIdentity": None}
    lock_fd = None
    sync_guard = None
    sync_guard_entered = False
    info = None
    material = bytearray()
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        sync_guard = drive_guard()
        sync_guard.__enter__()
        sync_guard_entered = True
        _record(receipt, "sync-lock", True, acquired=True)
        try:
            lock_fd = os.open(runtime_path(LOCK_PATH), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0:
                raise OSError("unsafe-lock")
            acquire_fd(lock_fd, blocking=False)
        except (OSError, BlockingIOError, LockUnavailable):
            raise Refusal("agathodaimon-nas-transaction-lock-unavailable", "transaction-lock")
        _record(receipt, "transaction-lock", True, acquired=True)
        info = _preflight(receipt, request["device"], request["role"], request.get("flash", False))
        receipt.update(partition=info["partition"], partlabel=info["partlabel"],
                       mapper=info["mapper"], mountpoint=info["mountpoint"])
        info.update(_preflight_reobserve(receipt, request, info))
        try:
            material, identity = _create_key(receipt, info["serviceRole"], info)
        finally:
            _zero(material)
        receipt.update(keyCreated=identity is not None, createdKeyIdentity=identity,
                       ok=True, first_missing_signal=None)
    except Refusal as failure:
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if failure.return_code is not None:
            receipt["returnCode"] = failure.return_code
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-key-create-aborted"
        receipt["failedStep"] = "key-create"
        _record(receipt, "key-create", False, observed="unexpected-error")
    finally:
        if info is not None and info.get("createdKeyIdentity") is not None:
            receipt.update(keyCreated=True, createdKeyIdentity=info["createdKeyIdentity"])
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if sync_guard_entered and sync_guard is not None:
            sync_guard.__exit__(None, None, None)
    return receipt


def format(request: dict[str, Any]) -> dict[str, Any]:
    receipt: dict[str, Any] = {"ok": False,
                               "first_missing_signal": "agathodaimon-nas-not-complete",
                               "role": request.get("role"), "device": request.get("device"),
                               "partition": None, "partlabel": None, "mapper": None, "mountpoint": None,
                               "createdPartitionIdentity": None, "steps": [], "servicesStarted": [],
                               "servicesNotRunning": [], "rolledBack": False, "rollbackSteps": []}
    lock_fd = None
    sync_guard = None
    sync_guard_entered = False
    info = None
    material = bytearray()
    mutations = {"diskMutationAttempted": False, "mapperOpenAttempted": False, "mountAttempted": False}
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        sync_guard = drive_guard()
        sync_guard.__enter__()
        sync_guard_entered = True
        _record(receipt, "sync-lock", True, acquired=True)
        try:
            lock_fd = os.open(runtime_path(LOCK_PATH), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0:
                raise OSError("unsafe-lock")
            acquire_fd(lock_fd, blocking=False)
        except (OSError, BlockingIOError, LockUnavailable):
            raise Refusal("agathodaimon-nas-transaction-lock-unavailable", "transaction-lock")
        _record(receipt, "transaction-lock", True, acquired=True)
        info = _preflight(receipt, request["device"], request["role"], request.get("flash", False))
        receipt.update(partition=info["partition"], partlabel=info["partlabel"],
                       mapper=info["mapper"], mountpoint=info["mountpoint"])
        info.update(_preflight_reobserve(receipt, request, info))
        info["device"] = request["device"]
        info["mutations"] = mutations
        material = _export_named_key(receipt, info["serviceRole"], "key-export")
        _format_span(receipt, info, material, mutations, info["partition"], info["device"], info["mapper"])
        receipt.update(ok=True, first_missing_signal=None)
    except Refusal as failure:
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if failure.return_code is not None:
            receipt["returnCode"] = failure.return_code
        if info is not None and mutations.get("diskMutationAttempted"):
            steps = _rollback_receipt(receipt, info, None, mutations, failure.signal_name, failure.return_code)
            receipt["rollbackSteps"] = steps
            receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-format-aborted"
        receipt["failedStep"] = "format"
        if info is not None and mutations.get("diskMutationAttempted"):
            steps = _rollback_receipt(receipt, info, None, mutations, receipt["first_missing_signal"])
            receipt["rollbackSteps"] = steps
            receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
    finally:
        _zero(material)
        receipt["diskMutationAttempted"] = mutations["diskMutationAttempted"] is True
        receipt["deviceIdentity"] = info.get("deviceIdentity") if info is not None else None
        receipt["diskCleanVerified"] = any(step.get("step") == "disk-clean-readback" and step.get("ok") is True
                                           for step in receipt["rollbackSteps"])
        if info is not None:
            receipt["createdPartitionIdentity"] = info.get("createdPartitionIdentity")
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if sync_guard_entered and sync_guard is not None:
            sync_guard.__exit__(None, None, None)
    return receipt


def seat(request: dict[str, Any]) -> dict[str, Any]:
    receipt: dict[str, Any] = {"ok": False,
                               "first_missing_signal": "agathodaimon-nas-not-complete",
                               "role": request.get("role"), "device": request.get("device"),
                               "partition": None, "partlabel": None, "mapper": None, "mountpoint": None,
                               "createdPartitionIdentity": request.get("createdPartitionIdentity"),
                               "steps": [], "servicesStarted": [], "servicesNotRunning": [],
                               "rolledBack": False, "rollbackSteps": []}
    lock_fd = None
    sync_guard = None
    sync_guard_entered = False
    info = None
    mutations = {"diskMutationAttempted": False, "mapperOpenAttempted": False, "mountAttempted": False}
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        sync_guard = drive_guard()
        sync_guard.__enter__()
        sync_guard_entered = True
        _record(receipt, "sync-lock", True, acquired=True)
        try:
            lock_fd = os.open(runtime_path(LOCK_PATH), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0:
                raise OSError("unsafe-lock")
            acquire_fd(lock_fd, blocking=False)
        except (OSError, BlockingIOError, LockUnavailable):
            raise Refusal("agathodaimon-nas-transaction-lock-unavailable", "transaction-lock")
        _record(receipt, "transaction-lock", True, acquired=True)
        info = _seat_info(receipt, request["device"], request["role"])
        info["createdPartitionIdentity"] = request["createdPartitionIdentity"]
        info["mutations"] = mutations
        receipt.update(partition=info["partition"], partlabel=info["partlabel"],
                       mapper=info["mapper"], mountpoint=info["mountpoint"])
        _seat_span(receipt, request, info, mutations, info["mapper"])
        receipt.update(ok=True, first_missing_signal=None)
    except Refusal as failure:
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if failure.return_code is not None:
            receipt["returnCode"] = failure.return_code
        if info is not None and (mutations.get("mountAttempted") or mutations.get("mapperOpenAttempted")):
            steps = _rollback_receipt(receipt, info, None, mutations, failure.signal_name, failure.return_code)
            receipt["rollbackSteps"] = steps
            receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-setup-seat-aborted"
        receipt["failedStep"] = "seat"
        if info is not None and (mutations.get("mountAttempted") or mutations.get("mapperOpenAttempted")):
            steps = _rollback_receipt(receipt, info, None, mutations, receipt["first_missing_signal"])
            receipt["rollbackSteps"] = steps
            receipt["rolledBack"] = bool(steps) and all(step.get("ok") is True for step in steps)
    finally:
        receipt["mutationAttempted"] = bool(mutations.get("mapperOpenAttempted") or mutations.get("mountAttempted"))
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if sync_guard_entered and sync_guard is not None:
            sync_guard.__exit__(None, None, None)
    return receipt


def rollback(request: dict[str, Any]) -> dict[str, Any]:
    """Rescue only changes witnessed by the individual setup stages."""
    role, device = request["role"], request["device"]
    expected = ROLE[role]
    info: dict[str, Any] = {
        "device": device, "partition": _partition_path(device), "mapper": expected["mapper"],
        "mountpoint": expected["mountpoint"], "mountUnit": expected["mount_unit"],
        "openUnit": expected["open_unit"], "serviceRole": key_record_for_role(role),
        "deviceIdentity": request.get("deviceIdentity"),
        "createdPartitionIdentity": request.get("createdPartitionIdentity"),
        "services": [], "unitsStarted": [], "servicesStarted": [], "directMountStarted": False,
    }
    receipt: dict[str, Any] = {"ok": False,
        "first_missing_signal": "agathodaimon-nas-not-complete", "role": role, "device": device,
        "steps": [], "rollbackSteps": [], "servicesStarted": [], "servicesNotRunning": [],
        "diskRetained": None, "keyRetained": None}
    lock_fd = None
    sync_guard = None
    entered = False
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        sync_guard = drive_guard()
        sync_guard.__enter__()
        entered = True
        _record(receipt, "sync-lock", True, acquired=True)
        try:
            lock_fd = os.open(runtime_path(LOCK_PATH), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0:
                raise OSError("unsafe-lock")
            acquire_fd(lock_fd, blocking=False)
        except (OSError, BlockingIOError, LockUnavailable):
            raise Refusal("agathodaimon-nas-transaction-lock-unavailable", "transaction-lock")
        _record(receipt, "transaction-lock", True, acquired=True)
        try:
            mapper_state = _mapper_state(receipt, info)
        except Exception:
            receipt["attachmentConflict"] = "mapper-unobservable"
            raise Refusal("agathodaimon-nas-setup-rescue-attachment-unobservable", "attachment-preflight") from None
        receipt["attachmentReadback"] = {"mapper": mapper_state}
        if mapper_state.get("exists") is not False:
            receipt["attachmentConflict"] = "mapper"
            raise Refusal("agathodaimon-nas-setup-rescue-attachment-present", "attachment-preflight")
        try:
            mount_state = _mount_readback(info)
        except Exception:
            receipt["attachmentConflict"] = "mountpoint-unobservable"
            raise Refusal("agathodaimon-nas-setup-rescue-attachment-unobservable", "attachment-preflight") from None
        receipt["attachmentReadback"]["mount"] = mount_state
        if mount_state.get("mounted") is not False:
            receipt["attachmentConflict"] = "mountpoint"
            raise Refusal("agathodaimon-nas-setup-rescue-attachment-present", "attachment-preflight")
        _record(receipt, "attachment-preflight", True, mapperAbsent=True, mountAbsent=True)
        for field in ("formatOk", "diskMutationAttempted", "diskCleanVerified", "seatMutationAttempted", "seatRolledBack"):
            value = request.get(field)
            if value is not None and type(value) is not bool:
                receipt["first_missing_field"] = field
                raise Refusal("agathodaimon-nas-request-invalid", "rescue-witness")
        seat_mutation, seat_rollback = request.get("seatMutationAttempted"), request.get("seatRolledBack")
        seat_ran = seat_mutation is not None or seat_rollback is not None
        if seat_ran and seat_mutation is not False and seat_rollback is not True:
            receipt.update(diskRetained="seat-rollback-incomplete", keyRetained="seat-rollback-incomplete")
            raise Refusal("agathodaimon-nas-setup-rescue-seat-rollback-incomplete", "seat-rollback")
        identity = request.get("createdKeyIdentity")
        valid_key = (isinstance(identity, dict) and all(type(identity.get(k)) is int and identity[k] >= 0
                                                        for k in ("dev", "ino", "uid", "mode")))
        if not valid_key:
            receipt["keyRetained"] = "createdKeyIdentity-null" if identity is None else "createdKeyIdentity-invalid"
            identity = None
        format_ok = request.get("formatOk")
        device_id, partition_id = request.get("deviceIdentity"), request.get("createdPartitionIdentity")
        valid_ids = all(isinstance(v, str) and re.fullmatch(r"[0-9]+:[0-9]+", v) for v in (device_id, partition_id))
        if format_ok is True and valid_ids:
            info["services"] = _list_enabled_nas_services(receipt, info["mountpoint"])
            records = _rollback(receipt, info, identity, {"diskMutationAttempted": True,
                                "mapperOpenAttempted": False, "mountAttempted": False})
            receipt["rollbackSteps"] = records
            if not records or not all(step.get("ok") is True for step in records):
                raise Refusal("agathodaimon-nas-setup-rescue-incomplete", "rollback")
            receipt.update(ok=True, first_missing_signal=None)
        else:
            if format_ok is True:
                receipt["diskRetained"] = "format-identity-missing-or-invalid"
            elif format_ok is False:
                receipt["diskRetained"] = "format-refused"
            else:
                receipt["diskRetained"] = "format-unrun"
            format_unrun = format_ok is None and request.get("diskMutationAttempted") is None
            clean = (format_ok is not True and (format_unrun or request.get("diskMutationAttempted") is False
                                                or request.get("diskCleanVerified") is True))
            if identity is not None and clean:
                records: list[dict[str, Any]] = []
                _cleanup_key(receipt, info["serviceRole"], identity, True, records)
                receipt["rollbackSteps"] = records
                if not records or not all(step.get("ok") is True for step in records):
                    raise Refusal("agathodaimon-nas-setup-rescue-key-cleanup-incomplete", "key-cleanup")
                receipt.update(ok=True, first_missing_signal=None)
            else:
                if identity is not None:
                    receipt["keyRetained"] = "disk-clean-unverified"
                raise Refusal("agathodaimon-nas-setup-rescue-witness-missing", "rescue-witness")
    except Refusal as failure:
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-setup-rescue-aborted"
        receipt["failedStep"] = "rollback"
    finally:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if entered and sync_guard is not None:
            sync_guard.__exit__(None, None, None)
    return receipt
