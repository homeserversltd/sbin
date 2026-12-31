"""NAS setup disk planning, mount guards, and preflight readback."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from agathodaimon.storage.nas.runtime import (
    _block_graph,
    _component,
    _device_identity,
    key_record_for_role,
    _list_enabled_nas_services,
    _mapper_state,
    _mountinfo,
    Refusal,
    ROLE,
    runtime_path,
)

from ._setup_support import _decode_output, _load_config, _record, _run, _safe_step
from agathodaimon._nidus.receipt_fields import nullable_signal

SYS_DEV_BLOCK = Path("/sys/dev/block")
SGDISK = "/usr/sbin/sgdisk"
UDEVADM = "/usr/bin/udevadm"
LSBLK = "/usr/bin/lsblk"
BLKID = "/usr/sbin/blkid"

GPT_LINUX_LUKS_TYPE = "8309"


def _lsblk_tree(receipt: dict[str, Any]) -> dict[str, Any]:
    cmd = [LSBLK, "--json", "--paths", "--output", "PATH,TYPE,MAJ:MIN,PKNAME,PARTLABEL"]
    result = _run(cmd)
    if result.returncode != 0:
        _record(receipt, "lsblk-census", False, rc=result.returncode)
        raise Refusal("agathodaimon-nas-block-census-failed", "lsblk-census", result.returncode)
    try:
        value = json.loads(result.stdout.decode("utf-8"))
        devices = value["blockdevices"]
        if not isinstance(devices, list) or not devices:
            raise ValueError
    except (UnicodeError, ValueError, KeyError, TypeError):
        _record(receipt, "lsblk-census", False, observed="invalid")
        raise Refusal("agathodaimon-nas-block-census-invalid", "lsblk-census")
    _record(receipt, "lsblk-census", True, deviceCount=_count_nodes(devices))
    return value


def _count_nodes(nodes: list[dict[str, Any]]) -> int:
    total = 0
    for node in nodes:
        if not isinstance(node, dict):
            raise Refusal("agathodaimon-nas-block-census-invalid", "lsblk-census")
        total += 1
        children = node.get("children", []) or []
        if not isinstance(children, list):
            raise Refusal("agathodaimon-nas-block-census-invalid", "lsblk-census")
        total += _count_nodes(children)
    return total


def _walk_nodes(value: dict[str, Any]):
    stack = list(reversed(value["blockdevices"]))
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.get("children", []) or []))


def _partition_path(device: str) -> str:
    name = os.path.basename(device)
    suffix = "p1" if re.fullmatch(r"(?:nvme\d+n\d+|mmcblk\d+|loop\d+)", name) else "1"
    return device + suffix


def _normalize_pkname(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if value.startswith("/dev/"):
        value = value[len("/dev/"):]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        return None
    return value


def _check_mountpoint_conflict(receipt: dict[str, Any], entries: list[dict[str, str]], mountpoint: str) -> None:
    conflicts = [entry for entry in entries if entry["target"] == mountpoint or entry["target"].startswith(mountpoint + "/")]
    if conflicts:
        _record(receipt, "mountpoint-preflight", False, mounted=True, conflictCount=len(conflicts))
        raise Refusal("agathodaimon-nas-mountpoint-in-use", "mountpoint-preflight")
    physical_mountpoint = runtime_path(mountpoint)
    try:
        metadata = os.lstat(physical_mountpoint)
    except FileNotFoundError:
        _record(receipt, "mountpoint-preflight", False, exists=False, empty=None)
        raise Refusal("agathodaimon-nas-mountpoint-unavailable", "mountpoint-preflight")
    except OSError:
        _record(receipt, "mountpoint-preflight", False, observed="unreadable")
        raise Refusal("agathodaimon-nas-mountpoint-unreadable", "mountpoint-preflight")
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        _record(receipt, "mountpoint-preflight", False, exists=True, directory=False)
        raise Refusal("agathodaimon-nas-mountpoint-not-directory", "mountpoint-preflight")
    try:
        with os.scandir(physical_mountpoint) as iterator:
            nonempty = next(iterator, None) is not None
    except OSError:
        _record(receipt, "mountpoint-preflight", False, exists=True, empty=None)
        raise Refusal("agathodaimon-nas-mountpoint-unreadable", "mountpoint-preflight")
    _record(receipt, "mountpoint-preflight", not nonempty, exists=True, empty=not nonempty)
    if nonempty:
        raise Refusal("agathodaimon-nas-mountpoint-not-empty", "mountpoint-preflight")


def _validate_vault_and_protected_mounts(receipt: dict[str, Any], target_component: set[str],
                                         edges: dict[str, set[str]], paths: dict[str, str],
                                         entries: list[dict[str, str]]) -> None:
    by_target = {entry["target"]: entry for entry in entries}
    for target in ("/", "/boot", "/vault"):
        entry = by_target.get(target)
        if target == "/vault" and entry is None:
            _record(receipt, "vault-mount-preflight", False, mounted=False)
            raise Refusal("agathodaimon-nas-vault-not-mounted", "vault-mount-preflight")
        if target == "/" and entry is None:
            _record(receipt, "root-mount-preflight", False, mounted=False)
            raise Refusal("agathodaimon-nas-root-mount-unobserved", "root-mount-preflight")
        if entry is None:
            # findmnt --target would resolve /boot to the containing root mount.
            containing = [row for row in entries if target.startswith(row["target"].rstrip("/") + "/")]
            if not containing:
                _record(receipt, "protected-mount-preflight", False, mount=target, observed="unresolved")
                raise Refusal("agathodaimon-nas-protected-mount-unobserved", "protected-mount-preflight")
            entry = max(containing, key=lambda row: len(row["target"]))
        identity = entry["dev"]
        component = _component(edges, identity)
        _record(receipt, "protected-mount-preflight", not bool(component & target_component), mount=target,
                device=identity, graphNodes=len(component))
        if component & target_component:
            raise Refusal("agathodaimon-nas-system-device-refused", "protected-mount-preflight")
    if by_target["/vault"]["fstype"] == "tmpfs" or not by_target["/vault"]["source"].startswith("/dev/"):
        _record(receipt, "vault-source-preflight", False, blockBacked=False)
        raise Refusal("agathodaimon-nas-vault-source-not-block", "vault-source-preflight")


def _preflight(receipt: dict[str, Any], device: str, role: str, flash: bool = False) -> dict[str, Any]:
    if os.geteuid() != 0:
        _record(receipt, "root-preflight", False, uid=os.geteuid())
        raise Refusal("agathodaimon-nas-root-required", "root-preflight")
    _record(receipt, "root-preflight", True, uid=0)
    identity = _device_identity(device, "device-preflight")
    tree = _lsblk_tree(receipt)
    matches = [node for node in _walk_nodes(tree) if node.get("path") == device]
    if len(matches) != 1:
        _record(receipt, "device-type-preflight", False, observed="missing-or-ambiguous")
        raise Refusal("agathodaimon-nas-device-not-in-block-census", "device-type-preflight")
    node = matches[0]
    dev_type = node.get("type")
    if dev_type not in {"disk", "loop"}:
        _record(receipt, "device-type-preflight", False, deviceType=dev_type)
        raise Refusal("agathodaimon-nas-whole-disk-required", "device-type-preflight")
    if node.get("maj:min") != identity:
        _record(receipt, "device-identity-preflight", False, statIdentity=identity, lsblkIdentity=node.get("maj:min"))
        raise Refusal("agathodaimon-nas-device-identity-mismatch", "device-identity-preflight")
    _record(receipt, "device-type-preflight", True, deviceType=dev_type, identity=identity)
    graph, graph_paths = _block_graph()
    target_component = _component(graph, identity)
    _record(receipt, "block-graph-preflight", True, graphNodes=len(graph), targetComponentNodes=len(target_component))
    entries = _mountinfo()
    _validate_vault_and_protected_mounts(receipt, target_component, graph, graph_paths, entries)
    _record(receipt, "vault-mount-preflight", True, mounted=True)
    mounted_ids = {entry["dev"] for entry in entries if entry["source"].startswith("/dev/") or entry["dev"] != "0:0"}
    for mounted_id in mounted_ids:
        if mounted_id in graph and _component(graph, mounted_id) & target_component:
            _record(receipt, "mounted-device-preflight", False, identity=mounted_id)
            raise Refusal("agathodaimon-nas-device-mounted", "mounted-device-preflight")
    _record(receipt, "mounted-device-preflight", True, observedMounts=len(entries))
    expected = ROLE[role]
    other_label = ROLE["backup" if role == "primary" else "primary"]["partlabel"]
    requested_labels = [row for row in _walk_nodes(tree) if row.get("partlabel") == expected["partlabel"]]
    target_labels = [row for row in _walk_nodes(tree) if row.get("type") == "part"
                     and _normalize_pkname(row.get("pkname")) == os.path.basename(device)
                     and row.get("partlabel") == other_label]
    if flash:
        role_labels = [row for row in _walk_nodes(tree)
                       if row.get("partlabel") in {expected["partlabel"], other_label}]
        foreign_labels = [row for row in requested_labels if row.get("type") == "part"
                          and _normalize_pkname(row.get("pkname")) != os.path.basename(device)]
        _record(receipt, "partlabel-preflight", not bool(foreign_labels),
                partlabel=expected["partlabel"], flash=flash,
                requestedLabelCount=len(requested_labels), oppositeRoleOnTarget=len(target_labels),
                roleLabelCount=len(role_labels), foreignLabelCount=len(foreign_labels),
                labelParents=[_normalize_pkname(row.get("pkname")) for row in role_labels])
        if foreign_labels:
            raise Refusal("agathodaimon-nas-partlabel-already-taken", "partlabel-preflight")
    elif requested_labels or target_labels:
        _record(receipt, "partlabel-preflight", False, partlabel=expected["partlabel"],
                flash=flash, requestedLabelCount=len(requested_labels), oppositeRoleOnTarget=len(target_labels))
        raise Refusal("agathodaimon-nas-partlabel-already-taken", "partlabel-preflight")
    else:
        _record(receipt, "partlabel-preflight", True, partlabel=expected["partlabel"], flash=flash,
                requestedLabelCount=len(requested_labels), oppositeRoleOnTarget=len(target_labels), matches=0)
    partition = _partition_path(device)
    mapper = expected["mapper"]
    mapper_path = runtime_path(f"/dev/mapper/{mapper}")
    try:
        os.lstat(mapper_path)
    except FileNotFoundError:
        mapper_exists = False
    except OSError:
        raise Refusal("agathodaimon-nas-mapper-unobservable", "mapper-preflight")
    else:
        mapper_exists = True
    _record(receipt, "mapper-preflight", not mapper_exists, mapper=mapper, exists=mapper_exists)
    if mapper_exists:
        raise Refusal("agathodaimon-nas-mapper-conflict", "mapper-preflight")
    _check_mountpoint_conflict(receipt, entries, expected["mountpoint"])
    unit_states_before: dict[str, dict[str, Any]] = {}
    config = _load_config(receipt, expected["mountpoint"], role=role)
    services = _list_enabled_nas_services(receipt, expected["mountpoint"])
    return {"deviceIdentity": identity, "deviceType": dev_type, "partition": partition,
            "mapper": mapper, "mountpoint": expected["mountpoint"], "partlabel": expected["partlabel"],
            "serviceRole": key_record_for_role(role), "role": role,
            "mountUnit": expected["mount_unit"], "openUnit": expected["open_unit"],
            "graph": graph, "targetComponent": target_component, "mountinfo": entries,
            "config": config, "services": services, "unitStatesBefore": unit_states_before,
            "unitsStarted": [], "servicesStarted": []}


def _probe_block_from_tree(receipt: dict[str, Any], device: str, expected_type: str | None = None) -> dict[str, Any] | None:
    result = _run([LSBLK, "--json", "--paths", "--output", "PATH,TYPE,MAJ:MIN,PKNAME,PARTLABEL", device])
    if result.returncode != 0:
        _record(receipt, "partition-readback", False, rc=result.returncode)
        return None
    try:
        value = json.loads(result.stdout.decode("utf-8"))
        nodes = list(_walk_nodes(value))
    except (UnicodeError, ValueError, KeyError, TypeError, Refusal):
        _record(receipt, "partition-readback", False, observed="invalid")
        return None
    matching = [row for row in nodes if row.get("path") == device]
    if len(matching) != 1:
        _record(receipt, "partition-readback", False, present=False)
        return None
    node = matching[0]
    try:
        stat_identity = _device_identity(device, "partition-readback")
    except Refusal:
        stat_identity = None
    okay = ((expected_type is None or node.get("type") == expected_type)
            and stat_identity is not None and node.get("maj:min") == stat_identity)
    _record(receipt, "partition-readback", okay, present=True, deviceType=node.get("type"), identity=node.get("maj:min"))
    return node if okay else None


def _probe_partlabel(receipt: dict[str, Any], partition: str, expected: str | None = None) -> bool:
    result = _run([BLKID, "-s", "PARTLABEL", "-o", "value", "--", partition])
    observed = _decode_output(result, "partlabel-readback") if result.returncode == 0 else ""
    okay = result.returncode == 0 and (expected is None or observed == expected)
    _record(receipt, "partlabel-readback", okay, matches=okay, partlabel=observed if observed in {ROLE["primary"]["partlabel"], ROLE["backup"]["partlabel"]} else None)
    return okay


def _capture_early_partition_identity(receipt: dict[str, Any], info: dict[str, Any]) -> None:
    """Bind rollback custody only to an exact, newly visible child partition."""
    device, partition = info["device"], info["partition"]
    expected_device = info["deviceIdentity"]
    try:
        device_identity = _device_identity(device, "early-partition-identity")
    except Refusal:
        _record(receipt, "early-partition-identity", False, observed=False,
                reason="whole-device-identity-unavailable")
        return
    if device_identity != expected_device:
        _record(receipt, "early-partition-identity", False, observed=False,
                reason="whole-device-identity-mismatch")
        return
    try:
        result = _run([LSBLK, "--json", "--paths", "--output", "PATH,TYPE,MAJ:MIN,PKNAME,PARTLABEL", device],
                      step="early-partition-identity")
    except Refusal as failure:
        _record(receipt, "early-partition-identity", False, observed=False,
                rc=failure.return_code, reason=failure.signal_name)
        return
    if result.returncode != 0:
        _record(receipt, "early-partition-identity", False, observed=False, rc=result.returncode)
        return
    try:
        value = json.loads(result.stdout.decode("utf-8"))
        nodes = list(_walk_nodes(value))
        roots = [row for row in nodes if row.get("path") == device]
        if (len(roots) != 1 or roots[0].get("type") not in {"disk", "loop"}
                or roots[0].get("maj:min") != expected_device):
            _record(receipt, "early-partition-identity", False, observed=False,
                    reason="whole-device-lsblk-identity-mismatch")
            return
        parent_name = os.path.basename(device)
        candidates = [row for row in nodes if row.get("type") == "part"
                      and _normalize_pkname(row.get("pkname")) == parent_name]
    except (UnicodeError, ValueError, KeyError, TypeError, Refusal):
        _record(receipt, "early-partition-identity", False, observed=False, reason="lsblk-invalid")
        return
    if not candidates:
        # Before udev, GPT may exist before either lsblk or /dev exposes the node.
        _record(receipt, "early-partition-identity", True, observed=False, present=False)
        return
    if len(candidates) != 1 or candidates[0].get("path") != partition:
        _record(receipt, "early-partition-identity", True, observed=False,
                present=True, candidateCount=len(candidates), reason="partition-ambiguous-or-unexpected")
        return
    row_identity = candidates[0].get("maj:min")
    if not isinstance(row_identity, str) or not re.fullmatch(r"\d+:\d+", row_identity):
        _record(receipt, "early-partition-identity", False, observed=False,
                reason="partition-lsblk-identity-invalid")
        return
    try:
        partition_identity = _device_identity(partition, "early-partition-identity")
    except Refusal:
        _record(receipt, "early-partition-identity", True, observed=False,
                present=True, reason="partition-node-not-yet-visible")
        return
    if partition_identity != row_identity:
        _record(receipt, "early-partition-identity", False, observed=False,
                reason="partition-identity-mismatch")
        return
    info["createdPartitionIdentity"] = partition_identity
    _record(receipt, "early-partition-identity", True, observed=True,
            identity=partition_identity, deviceIdentity=device_identity)


def _probe_partition_type(receipt: dict[str, Any], device: str) -> bool:
    result = _run([SGDISK, "--info=1", "--", device])
    if result.returncode != 0:
        _record(receipt, "partition-type-readback", False, rc=result.returncode)
        return False
    try:
        text = result.stdout.decode("utf-8")
    except UnicodeError:
        _record(receipt, "partition-type-readback", False, observed="invalid")
        return False
    matches = re.findall(
        r"(?m)^\s*Partition GUID code:\s*(8309|ca7d7ccb-63ed-4c53-861c-1742536059cc)(?=\s|$|\()",
        text, flags=re.IGNORECASE)
    normalized = [match.lower() for match in matches]
    okay = len(normalized) == 1 and normalized[0] in {
        "8309", "ca7d7ccb-63ed-4c53-861c-1742536059cc"}
    _record(receipt, "partition-type-readback", okay,
            typecode=GPT_LINUX_LUKS_TYPE if okay else None)
    return okay


def _preflight_reobserve(receipt: dict[str, Any], request: dict[str, Any], first: dict[str, Any]) -> dict[str, Any]:
    second = _preflight(receipt, request["device"], request["role"], request.get("flash", False))
    if second["deviceIdentity"] != first["deviceIdentity"]:
        raise Refusal("agathodaimon-nas-device-changed-before-erasure", "device-stability-preflight")
    if second["serviceRole"] != first["serviceRole"]:
        raise Refusal("agathodaimon-nas-key-record-changed", "key-preflight")
    _record(receipt, "device-stability-preflight", True, identity=second["deviceIdentity"], stable=True)
    return second


def _seat_info(receipt: dict[str, Any], device: str, role: str) -> dict[str, Any]:
    """Observe the already-formatted role without using the blank-disk preflight."""
    from agathodaimon.storage.nas.runtime import _observed_holder_info, role_partition

    expected = ROLE[role]
    identity = _device_identity(device, "device-preflight")
    tree = _lsblk_tree(receipt)
    matches = [node for node in _walk_nodes(tree) if node.get("path") == device]
    if len(matches) != 1:
        raise Refusal("agathodaimon-nas-device-not-in-block-census", "device-type-preflight")
    node = matches[0]
    if node.get("type") not in {"disk", "loop"}:
        raise Refusal("agathodaimon-nas-whole-disk-required", "device-type-preflight")
    if node.get("maj:min") != identity:
        raise Refusal("agathodaimon-nas-device-identity-mismatch", "device-identity-preflight")
    partition = _partition_path(device)
    parts = [row for row in _walk_nodes(tree) if row.get("path") == partition]
    if (len(parts) != 1 or parts[0].get("type") != "part"
            or _normalize_pkname(parts[0].get("pkname")) != os.path.basename(device)
            or parts[0].get("partlabel") != expected["partlabel"]):
        raise Refusal("agathodaimon-nas-partition-readback-missing", "partition-readback")
    partition_identity = _device_identity(partition, "partition-readback")
    if (parts[0].get("maj:min") != partition_identity
            or _device_identity(role_partition(role), "partlabel-device-readback") != partition_identity):
        raise Refusal("agathodaimon-nas-partition-readback-mismatch", "partition-readback")
    mapper_info = _observed_holder_info(receipt, {"partition": partition, "mapper": expected["mapper"],
                                                  "mountpoint": expected["mountpoint"]})
    mapper_state = _mapper_state(receipt, mapper_info)
    if mapper_state.get("exists") is not False:
        raise Refusal("agathodaimon-nas-mapper-conflict", "mapper-preflight")
    graph, graph_paths = _block_graph()
    target_component = _component(graph, identity)
    entries = _mountinfo()
    _validate_vault_and_protected_mounts(receipt, target_component, graph, graph_paths, entries)
    config = _load_config(receipt, expected["mountpoint"], role=role)
    services = _list_enabled_nas_services(receipt, expected["mountpoint"])
    return {"device": device, "deviceIdentity": identity, "deviceType": node["type"],
            "partition": partition, "mapper": expected["mapper"], "mountpoint": expected["mountpoint"],
            "partlabel": expected["partlabel"], "serviceRole": key_record_for_role(role), "role": role,
            "mountUnit": expected["mount_unit"], "openUnit": expected["open_unit"],
            "graph": graph, "targetComponent": target_component, "mountinfo": entries,
            "config": config, "services": services, "unitStatesBefore": {},
            "unitsStarted": [], "servicesStarted": []}


def plan(request: dict[str, Any]) -> dict[str, Any]:
    receipt: dict[str, Any] = {"ok": False,
                               "first_missing_signal": "agathodaimon-nas-not-complete",
                               "role": request.get("role"), "device": request.get("device"),
                               "partition": None, "partlabel": None, "mapper": None, "mountpoint": None,
                               "steps": [], "servicesStarted": [], "servicesNotRunning": [],
                               "rolledBack": False, "rollbackSteps": []}
    try:
        if os.geteuid() != 0:
            raise Refusal("agathodaimon-nas-root-required", "root-preflight")
        info = _preflight(receipt, request["device"], request["role"], request.get("flash", False))
        receipt.update(partition=info["partition"], partlabel=info["partlabel"],
                       mapper=info["mapper"], mountpoint=info["mountpoint"],
                       ok=True, first_missing_signal=None)
    except Refusal as failure:
        if not receipt["steps"] or receipt["steps"][-1]["step"] != failure.step:
            _record(receipt, failure.step, False, rc=failure.return_code)
        receipt["first_missing_signal"] = nullable_signal(failure.signal_name)
        receipt["failedStep"] = _safe_step(failure.step)
        if failure.return_code is not None:
            receipt["returnCode"] = failure.return_code
    except Exception:
        receipt["first_missing_signal"] = "agathodaimon-nas-plan-aborted"
        receipt["failedStep"] = "preflight"
        _record(receipt, "preflight", False, observed="unexpected-error")
    return receipt
