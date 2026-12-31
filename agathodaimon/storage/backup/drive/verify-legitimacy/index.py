"""Observe whether this box's backup drive is ready in the NAS format."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from subprocess import TimeoutExpired
import time
from typing import NamedTuple

from agathodaimon import _envelope
from agathodaimon._nidus.run import run
from agathodaimon.storage.backup.drive.card.index import own_box
from agathodaimon._nidus.receipt_fields import nullable_signal

LSBLK = "/usr/bin/lsblk"
BLKID = "/usr/sbin/blkid"
ROLE = "homeserver-backup-nas"
MOUNT = "/mnt/nas_backup"
MOUNTINFO = Path("/proc/self/mountinfo")
DEVICE = re.compile(r"/dev/(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}")
MODEL = re.compile(r"[\x20-\x2e\x30-\x7e]*")
DEVICE_ID = re.compile(r"[0-9]+:[0-9]+")
MISSING = {
    "partlabel": "backup-drive-partlabel-mismatch",
    "luks2": "backup-drive-not-luks2",
    "unlocked": "backup-drive-locked",
    "xfs": "backup-drive-not-xfs",
    "mountedRw": "backup-drive-not-mounted-rw",
}
UNAVAILABLE = "backup-drive-verify-unavailable"


class Mount(NamedTuple):
    mount_id: str
    parent_id: str
    device_id: str
    fstype: str
    rw: bool


def _rw(options):
    tokens = options.split(",")
    return "rw" in tokens and "ro" not in tokens


def _backup_mount():
    # Walk visible mounts by parent ID. A covered XFS mount, including one
    # hidden by an overmount on /mnt, does not make the backup path ready.
    layers = {"/": [], "/mnt": [], MOUNT: []}
    for line in MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape").split("\n"):
        if not line:
            continue
        head, separator, tail = line.partition(" - ")
        before, after = head.split(" "), tail.split(" ")
        if not separator or len(before) < 6 or len(after) != 3:
            raise ValueError("invalid mountinfo row")
        if before[4] not in layers:
            continue
        if not DEVICE_ID.fullmatch(before[2]):
            raise ValueError("invalid mount device identity")
        layers[before[4]].append(Mount(before[0], before[1], before[2], after[0],
                                       _rw(before[5]) and _rw(after[2])))
    roots = {row.mount_id for row in layers["/"]}
    base = [row for row in layers["/"] if row.parent_id not in roots or row.parent_id == row.mount_id]
    if len(base) != 1:
        raise ValueError("no unique mountinfo root")
    visible = base[0]
    for records in layers.values():
        above = {row.parent_id: row for row in records if row.mount_id != row.parent_id}
        while visible.mount_id in above:
            visible = above.pop(visible.mount_id)
    return visible if visible in layers[MOUNT] else None


def _bounded_run(command, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("backup drive observation timed out")
    return run(command, input="", encoding="utf-8", timeout=min(4, remaining))


def _walk(rows, parent=None):
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("type"), str):
            raise ValueError("invalid lsblk device")
        device_id = row.get("maj:min")
        if not isinstance(device_id, str) or not DEVICE_ID.fullmatch(device_id):
            raise ValueError("invalid lsblk device identity")
        children = row.get("children")
        if children is not None and not isinstance(children, list):
            raise ValueError("invalid lsblk children")
        yield row, parent
        yield from _walk(children or (), row)


def _device(value):
    return value if isinstance(value, str) and DEVICE.fullmatch(value) else None


def _partition_metadata(partition, deadline):
    path = _device(partition.get("path"))
    if path is None:
        raise ValueError("invalid partition path")
    # blkid's status 2 also covers inaccessible devices. Establish that the
    # selected node is readable and matches the census before probing it.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        node = os.fstat(fd)
        identity = f"{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}"
        if not stat.S_ISBLK(node.st_mode) or identity != partition["maj:min"]:
            raise ValueError("partition no longer matches the census")
        # Low-level mode bypasses the blkid cache and reads only metadata.
        probe = _bounded_run([BLKID, "--probe", "--output", "export", "--match-tag", "TYPE",
                              "--match-tag", "VERSION", "--match-tag", "PART_ENTRY_NAME",
                              "--match-tag", "PART_ENTRY_SCHEME", "--", path], deadline)
    finally:
        os.close(fd)
    if probe.returncode == 2 and not (probe.stderr or probe.stdout):
        return {}
    if probe.returncode != 0:
        raise ValueError("blkid probe failed")
    return dict(line.split("=", 1) for line in probe.stdout.split("\n") if line)


def _select(partitions, mount, deadline):
    if mount is not None:
        # The actual mount wins over a separately attached drive with our label.
        choices = [(part, disk, None) for part, disk in partitions
                   if any(row["maj:min"] == mount.device_id for row, _ in _walk((part,)))]
    else:
        choices = [(part, disk, None) for part, disk in partitions if part.get("partlabel") == ROLE]
        if not choices:
            # A missing udev label is not evidence of absence, even when locked.
            for part, disk in partitions:
                if part.get("partlabel") or disk.get("pttype") not in (None, "gpt"):
                    continue
                metadata = _partition_metadata(part, deadline)
                if metadata.get("PART_ENTRY_NAME") == ROLE:
                    choices.append((part, disk, metadata))
    if len(choices) > 1:
        raise ValueError("ambiguous backup partition")
    return next(iter(choices), None)


def _unavailable():
    return {"ok": False, "legit": False, "device": None, "partition": None, "partlabel": None,
            "model": None, "sizeBytes": None, "checks": dict.fromkeys(MISSING, False),
            "first_missing_signal": nullable_signal(UNAVAILABLE)}


def _verify(result):
    deadline = time.monotonic() + 12
    census = _bounded_run([LSBLK, "--all", "--json", "--tree", "--bytes", "--paths", "--output",
                           "PATH,TYPE,PARTLABEL,MAJ:MIN,MODEL,SIZE,FSTYPE,PTTYPE"], deadline)
    if census.returncode != 0:
        raise ValueError("lsblk census failed")
    rows = json.loads(census.stdout)["blockdevices"]
    if not isinstance(rows, list):
        raise ValueError("invalid lsblk census")
    partitions = [(row, parent or {}) for row, parent in _walk(rows) if row["type"] == "part"]
    mount = _backup_mount()
    choice = _select(partitions, mount, deadline)
    if choice is None:
        result.update(ok=True, first_missing_signal=nullable_signal(MISSING["partlabel"] if mount else "backup-drive-absent"))
        return

    partition, parent, metadata = choice
    if metadata is None:
        metadata = _partition_metadata(partition, deadline)
    label = metadata.get("PART_ENTRY_NAME", partition.get("partlabel"))
    scheme = metadata.get("PART_ENTRY_SCHEME", parent.get("pttype"))
    mappers = [row for row in partition.get("children") or () if row["type"] == "crypt"]
    mounted_mapper = next((row for row in mappers if mount and row["maj:min"] == mount.device_id), None)
    xfs = (mounted_mapper.get("fstype") == "xfs" if mounted_mapper is not None
           else any(row.get("fstype") == "xfs" for row in mappers))
    checks = {
        "partlabel": scheme == "gpt" and label == ROLE,
        "luks2": metadata.get("TYPE") == "crypto_LUKS" and metadata.get("VERSION") == "2",
        "unlocked": bool(mappers),
        "xfs": xfs,
        "mountedRw": bool(mounted_mapper and xfs and mount.fstype == "xfs" and mount.rw),
    }
    disk = parent if parent.get("type") == "disk" else {}
    model, size = disk.get("model"), disk.get("size")
    result.update(
        ok=True, legit=all(checks.values()), device=_device(disk.get("path")),
        partition=_device(partition.get("path")), partlabel=label if isinstance(label, str) and len(label) <= 64 else None,
        model=model if isinstance(model, str) and len(model) <= 64 and MODEL.fullmatch(model) else None,
        sizeBytes=size if type(size) is int and size >= 1 else None, checks=checks,
        first_missing_signal=nullable_signal(next((signal for name, signal in MISSING.items() if not checks[name]), "none")),
    )


def observe():
    result = _unavailable()
    box = own_box()
    if box is not None:
        result["box"] = box
    if os.geteuid() == 0:
        try:
            _verify(result)
        except (OSError, TimeoutExpired, ValueError, TypeError, KeyError, RecursionError):
            pass  # No partial observations become a verdict on substrate failure.
    return result


def main(argv=None):
    del argv
    try:
        _envelope.read(known_fields=(), max_input_bytes=65536)
    except (ValueError, RecursionError):
        result = _unavailable()
    else:
        result = observe()
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
