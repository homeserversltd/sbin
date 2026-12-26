"""NAS setup rollback guards, compensation, and receipts."""
from __future__ import annotations

import json
import os
import signal
import subprocess
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon.storage.nas.runtime import (
    _block_graph,
    _component,
    _device_identity,
    _mapper_state,
    _mount_readback,
    _mountinfo,
    Refusal,
    runtime_path,
    _systemctl,
    _systemctl_state,
    _update_services_not_running,
)

from ._setup_preflight import LSBLK, _normalize_pkname, SGDISK, SYS_DEV_BLOCK, UDEVADM, _walk_nodes
from ._setup_provision import _cleanup_key, CRYPTSETUP, WIPEFS
from ._setup_support import _run, _safe_step


def _run_rollback_command(rollback: list[dict[str, Any]], step: str, argv: Sequence[str],
                          verify: Callable[[], Any]) -> bool:
    try:
        result = _run(argv, timeout=90, step=step)
    except Refusal as failure:
        result = None
    try:
        observed = verify()
        okay = bool(observed)
    except Exception:
        observed = False
        okay = False
    rollback.append({"step": _safe_step(step), "ok": bool(result and result.returncode == 0 and okay),
                     "readback": {"rc": result.returncode if result else None, "observed": observed}})
    return okay


def _rollback_systemctl_state(receipt: dict[str, Any], unit: str, step: str) -> dict[str, Any]:
    try:
        return_code, observed = _systemctl_state(receipt, "is-active", unit, allowed={0, 3})
    except Refusal as failure:
        return {"state": None, "rc": failure.return_code, "reason": failure.signal_name}
    running = {"active", "reloading", "refreshing"}
    if return_code == 0 and observed in running:
        return {"state": observed, "rc": return_code}
    if return_code == 3 and observed in {"inactive", "failed", "activating", "deactivating"}:
        return {"state": observed, "rc": return_code}
    return {"state": None, "rc": return_code,
            "observed": observed or "empty", "reason": "service-state-unrecognized", "step": step}


def _rollback_stop_owned_unit(rollback: list[dict[str, Any]], receipt: dict[str, Any],
                              unit: str, step: str, initial: dict[str, Any], *,
                              allow_failed: bool = False) -> tuple[bool, dict[str, Any]]:
    stop_result = None
    stop_failure: str | None = None
    try:
        stop_result = _systemctl("stop", unit, timeout=180, step=step,
                                 runner=lambda argv: _run(argv, timeout=180, step=step))
    except Refusal as failure:
        stop_failure = failure.signal_name
        stop_rc = failure.return_code
    else:
        stop_rc = stop_result.returncode

    final_state = _rollback_systemctl_state(receipt, unit, step + "-state")
    initial_known = initial.get("state") is not None
    final_known = final_state.get("state") is not None
    inactive = final_state.get("state") == "inactive"
    not_running = inactive or (allow_failed and final_state.get("state") == "failed")
    stop_ok = stop_result is not None and stop_rc == 0
    if not initial_known:
        reason = initial.get("reason", "initial-state-unknown")
    elif stop_failure is not None:
        reason = stop_failure
    elif stop_rc != 0:
        reason = "stop-command-failed"
    elif not final_known:
        reason = final_state.get("reason", "post-stop-state-unknown")
    elif not not_running:
        reason = "unit-not-inactive"
    elif not inactive:
        reason = "failed-after-stop"
    else:
        reason = "inactive-after-stop"
    okay = bool(initial_known and stop_ok and final_known and not_running)
    rollback.append({"step": _safe_step(step), "ok": okay,
                     "readback": {"unit": unit, "owned": True, "initialState": initial.get("state"),
                                  "initialStateRc": initial.get("rc"),
                                  "initialStateReason": initial.get("reason"),
                                  "stopRc": stop_rc, "stopReason": stop_failure,
                                  "finalState": final_state.get("state"),
                                  "finalStateRc": final_state.get("rc"),
                                  "finalStateReason": final_state.get("reason"),
                                  "inactive": inactive, "notRunning": not_running,
                                  "reason": reason}})
    return okay, final_state


def _rollback_target_guard(receipt: dict[str, Any], info: dict[str, Any],
                           whole_disk_erasure_step: str | None = None) -> tuple[bool, dict[str, Any]]:
    device, partition = info["device"], info["partition"]
    expected_device = info["deviceIdentity"]
    expected_partition = info.get("createdPartitionIdentity")
    allowed_erasure_steps = {"wipe-created-disk-signatures", "zap-created-gpt"}
    if whole_disk_erasure_step not in {None, *allowed_erasure_steps}:
        return False, {"valid": False, "wholeDiskErasureStep": whole_disk_erasure_step,
                       "reason": "unrecognized-whole-disk-erasure-phase", "rc": None}
    try:
        observed_device = _device_identity(device, "rollback-device-identity")
    except Refusal as failure:
        return False, {"valid": False, "wholeDiskErasureStep": whole_disk_erasure_step,
                       "reason": failure.signal_name, "rc": failure.return_code}
    try:
        result = _run([LSBLK, "--json", "--paths", "--output", "PATH,TYPE,MAJ:MIN,PKNAME,PARTLABEL", device],
                      step="rollback-block-census")
    except Refusal as failure:
        return False, {"deviceIdentity": observed_device, "valid": False,
                       "wholeDiskErasureStep": whole_disk_erasure_step,
                       "reason": failure.signal_name, "rc": failure.return_code}
    if result.returncode != 0:
        return False, {"deviceIdentity": observed_device, "lsblkRc": result.returncode,
                       "wholeDiskErasureStep": whole_disk_erasure_step,
                       "rc": result.returncode, "valid": False, "reason": "block-census-failed"}
    try:
        value = json.loads(result.stdout.decode("utf-8"))
        nodes = list(_walk_nodes(value))
        roots = [row for row in nodes if row.get("path") == device]
        if len(roots) != 1 or roots[0].get("maj:min") != expected_device:
            return False, {"deviceIdentity": observed_device, "lsblkRc": result.returncode,
                           "wholeDiskErasureStep": whole_disk_erasure_step,
                           "rc": result.returncode, "lsblkRootCount": len(roots), "valid": False,
                           "reason": "whole-device-identity-mismatch"}
        partition_nodes = [row for row in nodes if row.get("type") == "part"]
        partitions = [row for row in partition_nodes if row.get("path") == partition]
        partition_node_identity = partitions[0].get("maj:min") if len(partitions) == 1 else None
        partition_parent_matches = (len(partitions) == 1
                                    and _normalize_pkname(partitions[0].get("pkname"))
                                    == os.path.basename(device))
        try:
            os.lstat(runtime_path(partition))
            partition_node_exists = True
        except FileNotFoundError:
            partition_node_exists = False
        except OSError:
            partition_node_exists = None

        partition_present = bool(partition_nodes) or partition_node_exists is True
        created_partition_matches = (partition_node_identity == expected_partition
                                     and partition_parent_matches)
        foreign_partition_count = len(partition_nodes) - (1 if created_partition_matches else 0)
        if expected_partition is None:
            partition_ok = not partition_nodes and partition_node_exists is False
            partition_reason = ("no-created-partition-identity-and-no-partitions" if partition_ok
                                else "unexpected-or-unreadable-partition-present")
        elif partition_present:
            partition_ok = (len(partition_nodes) == 1 and len(partitions) == 1
                            and partition_node_identity == expected_partition and partition_parent_matches
                            and partition_node_exists is True)
            if partition_ok:
                partition_ok = (_device_identity(partition, "rollback-partition-identity")
                                == expected_partition)
            partition_reason = ("created-partition-identity-preserved" if partition_ok
                                else "partition-or-parent-identity-mismatch")
        else:
            absence_observed = not partition_nodes and partition_node_exists is False
            partition_ok = absence_observed and whole_disk_erasure_step in allowed_erasure_steps
            if not absence_observed:
                partition_reason = "partition-absence-unproven-or-foreign-partition-present"
            elif partition_ok:
                partition_reason = "created-partition-absent-after-owned-whole-disk-erasure"
            else:
                partition_reason = "created-partition-absent-before-owned-whole-disk-erasure"
        if observed_device != expected_device or not partition_ok:
            return False, {"deviceIdentity": observed_device, "partitionIdentity": partition_node_identity,
                           "partitionExpected": expected_partition, "partitionPresent": partition_present,
                           "partitionParentMatches": partition_parent_matches,
                           "foreignPartitionCount": foreign_partition_count,
                           "wholeDiskErasureStep": whole_disk_erasure_step,
                           "partitionReason": partition_reason, "lsblkRc": result.returncode,
                           "rc": result.returncode, "valid": False,
                           "reason": "partition-or-device-identity-mismatch"}
        graph, _paths = _block_graph()
        component = _component(graph, expected_device)
        mapper_state = _mapper_state(receipt, info)
        if mapper_state.get("exists") is not False:
            return False, {"deviceIdentity": observed_device, "partitionIdentity": partition_node_identity,
                           "partitionExpected": expected_partition, "partitionPresent": partition_present,
                           "partitionParentMatches": partition_parent_matches,
                           "foreignPartitionCount": foreign_partition_count,
                           "wholeDiskErasureStep": whole_disk_erasure_step,
                           "mapperAbsent": False, "mapperStatusRc": mapper_state.get("statusRc"),
                           "lsblkRc": result.returncode, "rc": result.returncode,
                           "valid": False, "reason": "mapper-not-absent"}
        holders = []
        for identity in sorted(component):
            resolved = Path(runtime_path(SYS_DEV_BLOCK / identity)).resolve(strict=True)
            holder_dir = resolved / "holders"
            if not holder_dir.is_dir():
                return False, {"deviceIdentity": observed_device, "partitionIdentity": partition_node_identity,
                               "partitionExpected": expected_partition, "partitionPresent": partition_present,
                               "wholeDiskErasureStep": whole_disk_erasure_step,
                               "holdersReadable": False, "lsblkRc": result.returncode, "rc": result.returncode,
                               "valid": False, "reason": "holders-unreadable"}
            names = sorted(os.listdir(holder_dir))
            if names:
                holders.extend(names)
        entries = _mountinfo()
        mounts = [entry for entry in entries if entry["target"] == info["mountpoint"]
                  or entry["target"].startswith(info["mountpoint"] + "/")
                  or (entry["dev"] in graph and bool(_component(graph, entry["dev"]) & component))]
        valid = not holders and not mounts
        reason = (partition_reason if valid and expected_partition is not None and not partition_present
                  else "no-created-partition-identity-and-no-partitions" if valid and expected_partition is None
                  else "identity-holders-mounts-clear" if valid else "holders-or-mounts-present")
        return valid, {"deviceIdentity": observed_device, "partitionIdentity": partition_node_identity,
                       "partitionExpected": expected_partition, "partitionPresent": partition_present,
                       "partitionParentMatches": partition_parent_matches,
                       "foreignPartitionCount": foreign_partition_count,
                       "wholeDiskErasureStep": whole_disk_erasure_step,
                       "mapperAbsent": True, "holders": holders, "mountCount": len(mounts),
                       "lsblkRc": result.returncode, "rc": result.returncode, "valid": valid,
                       "reason": reason}
    except Refusal as failure:
        return False, {"valid": False, "wholeDiskErasureStep": whole_disk_erasure_step,
                       "reason": failure.signal_name, "rc": failure.return_code,
                       "lsblkRc": result.returncode}
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        return False, {"valid": False, "observation": "incomplete",
                       "wholeDiskErasureStep": whole_disk_erasure_step,
                       "reason": "guard-observation-incomplete", "rc": result.returncode,
                       "lsblkRc": result.returncode}


def _rollback(receipt: dict[str, Any], info: dict[str, Any] | None, key_identity: dict[str, Any] | None,
              mutations: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if info is None:
        return records
    device, partition, mapper, mountpoint = (info[k] for k in ("device", "partition", "mapper", "mountpoint"))
    attachment_attempted = bool(mutations.get("mountAttempted"))
    raw_owned_units = info.get("unitsStarted", [])
    owned_units = {unit for unit in raw_owned_units if isinstance(unit, str)} if isinstance(raw_owned_units, list) else set()
    mount_unit, open_unit = info["mountUnit"], info["openUnit"]
    units_clean = True
    mount_state: dict[str, Any] = {"mounted": True, "sourceMatches": False, "reason": "not-observed"}
    mount_conflict = False
    nested: list[dict[str, str]] = []
    try:
        mount_state = _mount_readback(info)
        all_mounts = _mountinfo()
        nested = [entry for entry in all_mounts if entry["target"].startswith(mountpoint + "/")]
    except Exception:
        mount_conflict = True
        mount_state = {"mounted": True, "sourceMatches": False, "reason": "mount-readback-unavailable"}
    if nested:
        mount_conflict = True
        records.append({"step": "foreign-nested-mount-conflict", "ok": False,
                        "readback": {"nestedCount": len(nested), "rc": mount_state.get("findmntRc"),
                                     "reason": "nested-mount-present"}})
    if mount_state.get("mounted") and not (attachment_attempted and info.get("directMountStarted") is True
                                             and mount_state.get("sourceMatches")
                                             and mount_state.get("fstype") == "xfs"):
        mount_conflict = True
        records.append({"step": "foreign-mount-conflict", "ok": False,
                        "readback": {"mounted": True, "sourceMatches": mount_state.get("sourceMatches", False),
                                     "rc": mount_state.get("findmntRc"),
                                     "reason": mount_state.get("reason", "mount-identity-or-filesystem-mismatch")}})
    records.append({"step": "mount-pre-unmount-readback", "ok": not mount_conflict,
                    "readback": {**mount_state, "nestedCount": len(nested),
                                 "reason": "owned-mount-or-absent" if not mount_conflict else "mount-cleanup-conflict"}})

    services_clean = True
    if attachment_attempted:
        running_states = {"active", "activating", "reloading", "refreshing", "deactivating"}
        owned_services = set(info.get("servicesStarted", []))
        for service in info.get("services", []):
            unit = service["unit"]
            initial = _rollback_systemctl_state(receipt, unit, "rollback-service-state")
            state = initial.get("state")
            if state in {"active", "inactive", "failed"}:
                _update_services_not_running(receipt, unit, state, initial.get("rc"))
            if service.get("activeBefore"):
                preserved = state == "active"
                reason = "preactive-service-still-running" if state in running_states else "preactive-state-not-active"
                services_clean = False
                records.append({"step": "preserve-preactive-service", "ok": preserved,
                                "readback": {"unit": unit, "activeBefore": True, "state": state,
                                             "rc": initial.get("rc"), "reason": reason}})
                continue
            if unit in owned_services:
                if state in running_states | {"failed"}:
                    stopped, final = _rollback_stop_owned_unit(
                        records, receipt, unit, "stop-new-service", initial, allow_failed=True)
                    if final.get("state") in {"active", "inactive", "failed"}:
                        _update_services_not_running(receipt, unit, final["state"], final.get("rc"))
                    services_clean = services_clean and stopped
                elif state == "inactive":
                    records.append({"step": "leave-inactive-service", "ok": True,
                                    "readback": {"unit": unit, "owned": True, "state": state,
                                                 "rc": initial.get("rc"), "reason": "already-inactive"}})
                else:
                    services_clean = False
                    records.append({"step": "dependent-service-cleanup-blocked", "ok": False,
                                    "readback": {"unit": unit, "owned": True, "state": state,
                                                 "rc": initial.get("rc"),
                                                 "reason": initial.get("reason", "service-state-unknown")}})
            elif state == "inactive":
                records.append({"step": "leave-inactive-service", "ok": True,
                                "readback": {"unit": unit, "owned": False, "state": state,
                                             "rc": initial.get("rc"), "reason": "inactive-not-transaction-owned"}})
            elif state == "failed":
                records.append({"step": "leave-nonrunning-service", "ok": True,
                                "readback": {"unit": unit, "owned": False, "state": state,
                                             "rc": initial.get("rc"), "reason": "failed-not-transaction-owned"}})
            else:
                services_clean = False
                records.append({"step": "dependent-service-cleanup-blocked", "ok": False,
                                "readback": {"unit": unit, "owned": False, "state": state,
                                             "rc": initial.get("rc"),
                                             "reason": initial.get("reason", "active-service-not-transaction-owned")}})
    elif info.get("servicesStarted"):
        services_clean = False
        records.append({"step": "dependent-service-cleanup-blocked", "ok": False,
                        "readback": {"reason": "service-ownership-without-attachment-attempt", "rc": None}})

    mount_absent = not mount_state.get("mounted") and not nested
    if attachment_attempted and mount_state.get("mounted"):
        if services_clean and not mount_conflict and info.get("directMountStarted") is True:
            try:
                command = _run(["/usr/bin/umount", mountpoint], timeout=180, step="unmount-owned-mount")
                rc = command.returncode
            except Refusal as failure:
                rc = failure.return_code
            try:
                observed = _mount_readback(info)
                nested_after = [row for row in _mountinfo() if row["target"].startswith(mountpoint + "/")]
                mount_absent = (observed.get("mounted") is False
                                and observed.get("findmntAbsent") is True and not nested_after)
            except Refusal:
                mount_absent = False
            units_clean = rc == 0 and mount_absent
            records.append({"step": "unmount-owned-mount", "ok": units_clean,
                            "readback": {"rc": rc, "absent": mount_absent,
                                         "reason": "unmounted" if units_clean else "busy-or-unobservable"}})
        else:
            units_clean = False
            records.append({"step": "unmount-owned-mount", "ok": False,
                            "readback": {"rc": None, "reason": "ownership-or-service-state-unproven"}})

    try:
        after_mount = _mount_readback(info)
        nested_after = [row for row in _mountinfo() if row["target"].startswith(mountpoint + "/")]
        mount_absent = not after_mount.get("mounted") and not nested_after
        mount_reason = "mount-and-nested-mounts-absent" if mount_absent else "mount-remains-or-readback-conflict"
        mount_rc = after_mount.get("findmntRc")
    except Refusal as failure:
        after_mount, nested_after, mount_absent = {"mounted": True, "sourceMatches": False}, [], False
        mount_reason, mount_rc = failure.signal_name, failure.return_code
    except Exception:
        after_mount, nested_after, mount_absent = {"mounted": True, "sourceMatches": False}, [], False
        mount_reason, mount_rc = "mount-readback-unavailable", None
    records.append({"step": "mount-final-readback", "ok": mount_absent,
                    "readback": {**after_mount, "nestedCount": len(nested_after),
                                 "rc": mount_rc, "reason": mount_reason}})
    mapper_closed = True
    has_disk_mutation = bool(mutations.get("diskMutationAttempted") or mutations.get("mapperOpenAttempted")
                              or mutations.get("mountAttempted"))
    mapper_close_safe = mount_absent and units_clean and services_clean
    if not mapper_close_safe and has_disk_mutation:
        mapper_closed = False
        reason = ("mount-not-absent" if not mount_absent else
                  "nas-units-not-stopped" if not units_clean else "dependent-services-not-stopped")
        records.append({"step": "mapper-close-blocked", "ok": False,
                        "readback": {"mountAbsent": mount_absent, "unitsClean": units_clean,
                                     "servicesClean": services_clean, "rc": None, "reason": reason}})
    elif has_disk_mutation:
        mapper_failure = None
        try:
            mapper_state = _mapper_state(receipt, info)
        except Refusal as failure:
            mapper_state = {"exists": None, "backingMatches": None}
            mapper_failure = failure
        if mapper_state.get("exists") is True and mapper_state.get("backingMatches") is True:
            close = None
            close_failure = None
            try:
                close = _run([CRYPTSETUP, "close", mapper], timeout=180, step="close-format-mapper")
                close_rc = close.returncode
            except Refusal as failure:
                close_failure = failure.signal_name
                close_rc = failure.return_code
            try:
                after_close = _mapper_state(receipt, info)
                mapper_absent = after_close.get("exists") is False
                readback_reason = "mapper-absent" if mapper_absent else "mapper-still-present-or-unknown"
                readback_rc = None
            except Refusal as failure:
                after_close = {"exists": None, "backingMatches": None}
                mapper_absent = False
                readback_reason = failure.signal_name
                readback_rc = failure.return_code
            mapper_closed = close is not None and close.returncode == 0 and mapper_absent
            reason = ("closed-and-absent" if mapper_closed else close_failure or
                      ("close-command-failed" if close is not None and close.returncode != 0 else readback_reason))
            records.append({"step": "close-format-mapper", "ok": mapper_closed,
                            "readback": {"rc": close_rc, "readbackRc": readback_rc,
                                         "initialMapperStatusRc": mapper_state.get("statusRc"),
                                         "finalMapperStatusRc": after_close.get("statusRc"),
                                         "absent": mapper_absent, "backingMatches": True, "reason": reason}})
        elif mapper_state.get("exists") is False:
            mapper_closed = True
            records.append({"step": "mapper-absent", "ok": True,
                            "readback": {"absent": True, "rc": None, "reason": "mapper-already-absent"}})
        else:
            mapper_closed = False
            records.append({"step": "mapper-identity-conflict", "ok": False,
                            "readback": {"exists": mapper_state.get("exists"),
                                         "backingMatches": mapper_state.get("backingMatches"),
                                         "rc": mapper_failure.return_code if mapper_failure else None,
                                         "reason": mapper_failure.signal_name if mapper_failure else
                                         "mapper-identity-not-proven"}})

    disk_clean = not mutations.get("diskMutationAttempted")
    if mutations.get("diskMutationAttempted"):
        expected_partition = info.get("createdPartitionIdentity")
        actions: list[tuple[str, list[str]]] = []
        if expected_partition is not None:
            actions.append(("wipe-created-partition", [WIPEFS, "--all", "--force", "--", partition]))
        else:
            records.append({"step": "partition-absent-before-rollback", "ok": True,
                            "readback": {"identity": None, "rc": None,
                                         "reason": "no-created-partition-identity"}})
        actions.extend([("wipe-created-disk-signatures", [WIPEFS, "--all", "--force", "--", device]),
                        ("zap-created-gpt", [SGDISK, "--zap-all", "--", device])])
        safe_to_wipe = mount_absent and mapper_closed and units_clean and services_clean
        dependencies = []
        if not mount_absent:
            dependencies.append("mount-not-absent")
        if not mapper_closed:
            dependencies.append("mapper-not-closed")
        if not units_clean:
            dependencies.append("nas-units-not-clean")
        if not services_clean:
            dependencies.append("dependent-services-not-clean")
        wipe_sequence_ok = safe_to_wipe
        whole_disk_erasure_step = None
        if not safe_to_wipe:
            reason = "+".join(dependencies) or "rollback-dependency-not-clean"
            records.append({"step": "disk-wipe-blocked", "ok": False,
                            "readback": {"mountAbsent": mount_absent, "mapperClosed": mapper_closed,
                                         "unitsClean": units_clean, "servicesClean": services_clean,
                                         "rc": None, "reason": reason}})
            for step, _argv in actions:
                records.append({"step": step, "ok": False,
                                "readback": {"attempted": False, "rc": None,
                                             "reason": "rollback-dependency-not-clean"}})
        else:
            for step, argv in actions:
                if not wipe_sequence_ok:
                    records.append({"step": step, "ok": False,
                                    "readback": {"attempted": False, "rc": None,
                                                 "reason": "prior-guard-or-wipe-failed"}})
                    continue
                guarded, guard = _rollback_target_guard(
                    receipt, info, whole_disk_erasure_step=whole_disk_erasure_step)
                records.append({"step": "guard-" + step, "ok": guarded,
                                "readback": {**guard, "rc": guard.get("rc"),
                                             "reason": guard.get("reason", "guard-valid" if guarded else "guard-refused")}})
                if not guarded:
                    wipe_sequence_ok = False
                    records.append({"step": step, "ok": False,
                                    "readback": {"attempted": False, "rc": None,
                                                 "guard": guard, "reason": "disk-identity-guard-refused"}})
                    continue
                command = None
                command_failure = None
                try:
                    command = _run(argv, step=step)
                    command_rc = command.returncode
                except Refusal as failure:
                    command_failure = failure.signal_name
                    command_rc = failure.return_code
                command_ok = command is not None and command.returncode == 0
                records.append({"step": step, "ok": command_ok,
                                "readback": {"attempted": True, "rc": command_rc, "guard": guard,
                                             "wholeDiskErasureStep": step if command_ok and step in {
                                                 "wipe-created-disk-signatures", "zap-created-gpt"}
                                             else whole_disk_erasure_step,
                                             "reason": "wipe-command-complete" if command_ok else
                                             command_failure or "wipe-command-failed"}})
                if not command_ok:
                    wipe_sequence_ok = False
                elif step in {"wipe-created-disk-signatures", "zap-created-gpt"}:
                    whole_disk_erasure_step = step
            if wipe_sequence_ok:
                def observe_rollback_command(step: str, argv: Sequence[str]) -> subprocess.CompletedProcess[bytes] | None:
                    try:
                        result = _run(argv, step=step)
                    except Refusal as failure:
                        records.append({"step": step, "ok": False,
                                        "readback": {"rc": failure.return_code,
                                                     "reason": failure.signal_name}})
                        return None
                    okay = result.returncode == 0
                    records.append({"step": step, "ok": okay,
                                    "readback": {"rc": result.returncode,
                                                 "reason": "command-complete" if okay else "command-failed"}})
                    return result

                trigger = observe_rollback_command(
                    "rollback-udev-trigger", [UDEVADM, "trigger", "--subsystem-match=block", "--action=change"])
                settle = observe_rollback_command("rollback-udev-settle", [UDEVADM, "settle", "--timeout=30"])
                signatures = observe_rollback_command(
                    "rollback-signature-readback", [WIPEFS, "--noheadings", "--output", "TYPE", "--", device])
                tree = observe_rollback_command(
                    "rollback-partition-readback",
                    [LSBLK, "--json", "--paths", "--output", "PATH,TYPE,MAJ:MIN,PKNAME,PARTLABEL", device])
                signature_text = signatures.stdout.decode("utf-8", "ignore").strip() if signatures else ""
                roots: list[dict[str, Any]] = []
                partitions_absent = False
                parse_reason = None
                if tree is not None and tree.returncode == 0:
                    try:
                        nodes = list(_walk_nodes(json.loads(tree.stdout.decode("utf-8"))))
                        roots = [row for row in nodes if row.get("path") == device
                                 and row.get("maj:min") == info["deviceIdentity"]]
                        partitions_absent = bool(roots) and not any(row.get("type") == "part" for row in nodes)
                    except (UnicodeError, ValueError, KeyError, TypeError, Refusal):
                        parse_reason = "partition-readback-invalid"
                elif tree is not None:
                    parse_reason = "partition-readback-command-failed"
                else:
                    parse_reason = "partition-readback-command-unavailable"
                if parse_reason is not None:
                    records.append({"step": "disk-partition-readback", "ok": False,
                                    "readback": {"rc": tree.returncode if tree else None,
                                                 "reason": parse_reason}})
                signatures_absent = signatures is not None and signatures.returncode == 0 and not signature_text
                disk_clean = (trigger is not None and trigger.returncode == 0
                              and settle is not None and settle.returncode == 0
                              and signatures_absent and tree is not None and tree.returncode == 0
                              and partitions_absent and bool(roots))
                verify_reasons = []
                if trigger is None or trigger.returncode != 0:
                    verify_reasons.append("udev-trigger-failed")
                if settle is None or settle.returncode != 0:
                    verify_reasons.append("udev-settle-failed")
                if not signatures_absent:
                    verify_reasons.append("disk-signatures-remain-or-unreadable")
                if not partitions_absent or not roots:
                    verify_reasons.append("partition-or-device-readback-mismatch")
                records.append({"step": "disk-clean-readback", "ok": disk_clean,
                                "readback": {"udevTriggerRc": trigger.returncode if trigger else None,
                                             "udevSettleRc": settle.returncode if settle else None,
                                             "signatureRc": signatures.returncode if signatures else None,
                                             "signaturesAbsent": signatures_absent,
                                             "lsblkRc": tree.returncode if tree else None,
                                             "partitionsAbsent": partitions_absent,
                                             "deviceIdentityMatched": bool(roots),
                                             "reason": "disk-blank-verified" if disk_clean else
                                             "+".join(verify_reasons) or "disk-readback-incomplete"}})
            else:
                disk_clean = False
                records.append({"step": "disk-clean-readback", "ok": False,
                                "readback": {"attempted": False, "rc": None,
                                             "reason": "wipe-guard-or-command-failed"}})
    else:
        records.append({"step": "disk-unchanged", "ok": True,
                        "readback": {"mutationAttempted": False, "rc": None,
                                     "reason": "no-disk-mutation-attempted"}})
    cleanup_certain = disk_clean and mapper_closed and mount_absent and units_clean and services_clean
    _cleanup_key(receipt, info["serviceRole"], key_identity, cleanup_certain, records)
    receipt["servicesStarted"] = list(info.get("servicesStarted", []))
    return records


def _rollback_receipt(receipt: dict[str, Any], info: dict[str, Any], key_identity: dict[str, Any] | None,
                      mutations: dict[str, Any], failure_signal: str | None = None,
                      failure_return_code: int | None = None) -> list[dict[str, Any]]:
    if failure_signal == "agathodaimon-nas-command-group-unreaped":
        steps = [{"step": "rollback-blocked-child-group", "ok": False,
                  "readback": {"childGroupReaped": False, "rc": failure_return_code,
                               "reason": "avoided-racing-unknown-child-mutation"}}]
        if key_identity is not None:
            steps.append({"step": "retain-created-key", "ok": False,
                          "readback": {"identityKnown": True, "cleanupCertain": False, "rc": None,
                                       "reason": "rollback-incomplete"}})
        return steps
    prior = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            prior[signum] = signal.signal(signum, signal.SIG_IGN)
        except ValueError:
            pass
    try:
        return _rollback(receipt, info, key_identity, mutations)
    except Exception:
        steps = [{"step": "rollback-observation", "ok": False,
                  "readback": {"observed": "rollback-raised", "rc": None,
                               "reason": "rollback-observation-raised"}}]
        if key_identity is not None:
            steps.append({"step": "retain-created-key", "ok": False,
                          "readback": {"identityKnown": True, "cleanupCertain": False, "rc": None,
                                       "reason": "rollback-incomplete"}})
        return steps
    finally:
        for signum, handler in prior.items():
            try:
                signal.signal(signum, handler)
            except ValueError:
                pass
