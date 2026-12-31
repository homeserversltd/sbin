"""Clear one detached NAS role PARTLABEL to the neutral label data."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from agathodaimon import _deed, _envelope
from agathodaimon.storage.nas import labels, runtime
from agathodaimon._nidus.receipt_fields import nullable_signal

_ROLES = frozenset({"homeserver-primary-nas", "homeserver-backup-nas"})
_LABEL = "data"


def _disk_for(identity):
    step = "partition-disk-readback"
    sys_dev = runtime.runtime_path(runtime.SYS_DEV_BLOCK)
    node = runtime._safe_resolve(sys_dev / identity, step)
    try:
        number_file = node / "partition"
        root = runtime._scratch_root()
        if root is not None:
            runtime._assert_inside_scratch(number_file, root)
        number = number_file.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise runtime.Refusal("agathodaimon-nas-partition-number-unobservable", step) from None
    if not re.fullmatch(r"[1-9][0-9]{0,8}", number):
        raise runtime.Refusal("agathodaimon-nas-partition-number-invalid", step)
    parent = node.parent
    disk_id = runtime._sysfs_dev(parent)
    disk = "/dev/" + parent.name
    if (not re.fullmatch(r"/dev/[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", disk)
            or runtime._safe_resolve(sys_dev / disk_id, step) != parent
            or runtime._device_identity(disk, step) != disk_id):
        raise runtime.Refusal("agathodaimon-nas-parent-identity-mismatch", step)
    return disk, disk_id, int(number)


def _preflight(current):
    row = labels.select(current)
    disk, disk_id, number = _disk_for(row["identity"])
    graph, paths = runtime._block_graph()
    component = runtime._component(graph, disk_id)
    if row["identity"] not in component:
        raise runtime.Refusal("agathodaimon-nas-partition-identity-mismatch", "partlabel-preflight")
    if any(runtime._list_holders(identity) for identity in sorted(component)):
        raise runtime.Refusal("agathodaimon-nas-partition-held", "partition-holder-preflight")
    sources = {paths.get(identity) for identity in component}
    for mount in runtime._mountinfo():
        if mount["dev"] in component or mount["source"] in sources:
            raise runtime.Refusal("agathodaimon-nas-partition-mounted", "partition-mount-preflight")
    return row, disk, disk_id, number


def _perform(current):
    receipt: dict[str, Any] = {"ok": False, "current_label": current, "steps": []}
    started = time.monotonic()
    attempted = False
    try:
        if not isinstance(current, str) or current not in _ROLES:
            raise runtime.Refusal("agathodaimon-nas-partlabel-invalid", "request")
        receipt["label"] = _LABEL
        runtime._require_root(receipt)
        with runtime.drive_guard():
            before = _preflight(current)
            row, disk, disk_id, number = before
            runtime._record(receipt, "partlabel-preflight", True, partition=row["path"],
                            identity=row["identity"], disk=disk, diskIdentity=disk_id, partitionNumber=number)
            if _preflight(current) != before:
                raise runtime.Refusal("agathodaimon-nas-partition-identity-mismatch", "partlabel-preflight")
            attempted = True
            result = runtime._run(["/usr/sbin/sgdisk", f"--change-name={number}:{_LABEL}", "--", disk],
                                  step="partlabel-write", timeout=60)
            runtime._record(receipt, "partlabel-write", result.returncode == 0, rc=result.returncode)
            if result.returncode != 0:
                raise runtime.Refusal("agathodaimon-nas-partlabel-write-failed", "partlabel-write", result.returncode)
            settle = runtime._run(["/usr/bin/udevadm", "settle", "--timeout=30"], step="udev-settle")
            runtime._record(receipt, "udev-settle", settle.returncode == 0, rc=settle.returncode)
            if settle.returncode != 0:
                raise runtime.Refusal("agathodaimon-nas-udev-settle-failed", "udev-settle", settle.returncode)
            # A GPT reread may change the minor; verify the same partition slot on the same disk.
            partition = row["path"]
            identity = runtime._device_identity(partition, "partlabel-readback")
            if _disk_for(identity) != (disk, disk_id, number):
                raise runtime.Refusal("agathodaimon-nas-partition-identity-mismatch", "partlabel-readback")
            check = runtime._run([runtime.BLKID, "-c", "/dev/null", "-s", "PARTLABEL", "-o", "value", "--", partition],
                                 step="partlabel-readback")
            if check.returncode != 0 or runtime._decode_output(check, "partlabel-readback") != _LABEL:
                raise runtime.Refusal("agathodaimon-nas-partlabel-readback-mismatch", "partlabel-readback", check.returncode)
            runtime._record(receipt, "partlabel-readback", True, partition=partition, identity=identity, label=_LABEL)
            receipt.update(ok=True, state="partlabel-unassigned", partition=partition,
                           deviceIdentity=identity, first_missing_signal=None)
    except runtime.Refusal as error:
        runtime._attach_failure(receipt, error)
    if attempted and not _deed.send("sbin", "partlabel-unassign", receipt["ok"], target="nas-partition",
                                    duration_ms=int((time.monotonic() - started) * 1000),
                                    signal=receipt["first_missing_signal"]):
        signal = "agathodaimon-nas-deed-log-unavailable"
        receipt["deedLogSignal"] = signal
        if receipt["ok"]:
            receipt.update(ok=False, first_missing_signal=nullable_signal(signal), failedStep="deed-log",
                           mutationOutcome="completed-deed-unrecorded")
            runtime._record(receipt, "deed-log", False, recorded=False)
    return receipt


def main(argv=None):
    del argv
    request = None
    try:
        request = _envelope.read_fields("current_label")
        receipt = _perform(request.payload.get("current_label"))
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "agathodaimon-nas-request-invalid",
                   "failedStep": "request", "steps": []}
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1
