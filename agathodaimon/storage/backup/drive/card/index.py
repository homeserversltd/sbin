"""Read this box's mounted backup-drive facts without credential access."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import socket
import time

from agathodaimon import _envelope
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.storage.nas import runtime

LSBLK = "/usr/bin/lsblk"
SMARTCTL = "/usr/sbin/smartctl"
ROLE = "homeserver-backup-nas"
MOUNT = "/mnt/nas_backup"
TRANSPORTS = frozenset(("usb", "sata", "ata", "nvme", "sas", "scsi", "mmc",
                        "virtio", "iscsi", "fc", "spi", "ieee1394"))
HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


def own_box():
    try:
        info = json.loads(appliance_runtime_path("ruyi").read_text(encoding="utf-8"))
        mac = info.get("self", {}).get("mac")
        host = socket.gethostname()
        if (not isinstance(mac, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac)
                or not isinstance(host, str) or len(host) > 253 or not HOSTNAME.fullmatch(host)):
            return None
        return {"mac": mac.lower(), "hostname": host}
    except (OSError, ValueError, UnicodeError, AttributeError, TypeError):
        return None


def _health(disk, transport, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 16
    commands = []
    if transport == "usb":
        commands.append(([SMARTCTL, "-d", "sat", "-A", "-j", disk], True))
    commands.append(([SMARTCTL, "-H", "-j", disk], False))
    for command, attributes in commands:
        remaining = deadline - time.monotonic()
        if remaining < 1:
            return "unknown"
        try:
            result = runtime._run(command, timeout=min(8, remaining), step="smart-health")
            data = json.loads(result.stdout)
            if attributes:
                table = data.get("ata_smart_attributes", {}).get("table")
                if (isinstance(table, list) and table and
                        all(isinstance(row, dict) and isinstance(row.get("flags"), dict)
                            and "prefailure" in row["flags"] and "when_failed" in row
                            for row in table)):
                    return "failed" if any(row["flags"]["prefailure"] is True and
                                           row["when_failed"] == "now" for row in table) else "passed"
            else:
                passed = data.get("smart_status", {}).get("passed")
                if isinstance(passed, bool):
                    return "passed" if passed else "failed"
        except (runtime.Refusal, ValueError, TypeError, AttributeError):
            pass
    return "unknown"


def _errors(disk):
    # Linux's ioerr_cnt counts failed SCSI commands of every kind, not just
    # reads.  It cannot truthfully populate the seat's read-error field.
    del disk
    return None


def observe():
    deadline = time.monotonic() + 16
    result = {"ok": False, "present": False, "model": None, "sizeBytes": None,
              "usedBytes": None, "freeBytes": None, "health": "unknown",
              "readErrors": None, "transport": None, "candidates": [],
              "firstMissingSignal": "backup-drive-card-unavailable"}
    box = own_box()
    if box is not None:
        result["box"] = box
    try:
        if os.geteuid() != 0:
            return result
        census = runtime._run([LSBLK, "--all", "--json", "--tree", "--bytes", "--paths", "--output",
                               "PATH,TYPE,PARTLABEL,MAJ:MIN,MODEL,SIZE,TRAN,RM,FSTYPE,PTTYPE,MOUNTPOINTS"],
                              timeout=min(4, max(0, deadline - time.monotonic())), step="drive-census")
        if census.returncode:
            return result
        tree = json.loads(census.stdout)["blockdevices"]
        if not isinstance(tree, list):
            return result
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
        if not lines:
            return result
        targets = [line.split() for line in lines if len(line.split()) >= 6 and line.split()[4] == MOUNT]
        mounted_id = None
        if targets:
            stat = os.stat(MOUNT)
            mounted_id = f"{os.major(stat.st_dev)}:{os.minor(stat.st_dev)}"
            if not any(row[2] == mounted_id for row in targets):
                mounted_id = None
        matches = []

        def descendants(node):
            ids = set()
            identity = node.get("maj:min")
            if isinstance(identity, str):
                ids.add(identity)
            for child in node.get("children", []) or []:
                ids.update(descendants(child))
            return ids

        def visit(row, disk=None):
            if not isinstance(row, dict):
                raise ValueError("invalid device")
            if row.get("type") == "disk":
                disk = row
            label = row.get("partlabel")
            if (row.get("type") == "part" and label is None and mounted_id is not None
                    and mounted_id in descendants(row)):
                path = row.get("path")
                remaining = deadline - time.monotonic()
                if (remaining >= 1 and isinstance(path, str)
                        and re.fullmatch(r"/dev/[A-Za-z0-9_.-]+", path)):
                    try:
                        probe = runtime._run(["/usr/sbin/blkid", "-p", "-s", "PART_ENTRY_NAME", "-o", "value", path],
                                             timeout=min(4, remaining), step="drive-label")
                        if probe.returncode == 0:
                            label = probe.stdout.decode("utf-8").strip()
                    except (OSError, runtime.Refusal, UnicodeError):
                        pass
            if row.get("type") == "part" and label == ROLE:
                if disk is None or not isinstance(disk.get("path"), str) or not disk["path"].startswith("/dev/"):
                    raise ValueError("invalid disk")
                matches.append((disk, row))
            children = row.get("children", []) or []
            if not isinstance(children, list):
                raise ValueError("invalid children")
            for child in children:
                visit(child, disk)

        for row in tree:
            visit(row)

        def nodes(row):
            yield row
            for child in row.get("children", []) or []:
                yield from nodes(child)

        candidates = []
        for disk in tree:
            if disk.get("type") != "disk" or not (disk.get("rm") in (True, 1, "1") or disk.get("tran") == "usb"):
                continue
            path, size = disk.get("path"), disk.get("size")
            if (not isinstance(path, str) or not re.fullmatch(r"/dev/(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}", path)
                    or type(size) is not int or size < 1):
                continue
            family = list(nodes(disk))
            if any(any(point for point in (node.get("mountpoints") or [])) for node in family):
                continue
            model = disk.get("model")
            if not isinstance(model, str) or len(model) > 64 or not re.fullmatch(r"[\x20-\x2e\x30-\x7e]*", model):
                model = None
            transport = disk.get("tran")
            if not isinstance(transport, str) or transport not in TRANSPORTS:
                transport = None
            candidates.append({"device": path, "model": model, "sizeBytes": int(size),
                               "transport": transport,
                               "blank": not (disk.get("children") or disk.get("pttype") or disk.get("fstype")),
                               "hasRoleLabel": any(node.get("type") == "part" and node.get("partlabel") == ROLE
                                                   for node in family[1:])})
        result["candidates"] = candidates
        # Only matching partitions backing the active mount can be the card.
        # Other attached disks may legitimately carry the same role label.
        result.update(ok=True, firstMissingSignal="none")
        if mounted_id is None:
            return result
        mounted_matches = [(disk, part) for disk, part in matches if mounted_id in descendants(part)]
        if len(mounted_matches) > 1:
            result.update(ok=False, candidates=[], firstMissingSignal="backup-drive-card-unavailable")
            return result
        if not mounted_matches:
            return result
        disk, partition = mounted_matches[0]
        model = disk.get("model")
        if not isinstance(model, str) or len(model) > 64 or not re.fullmatch(r"[\x20-\x2e\x30-\x7e]*", model):
            model = None
        transport = disk.get("tran")
        if not isinstance(transport, str) or transport not in TRANSPORTS:
            transport = None
        size = disk.get("size")
        if type(size) is not int or size < 0:
            size = None
        result.update(present=True, model=model, sizeBytes=size, transport=transport,
                      health=_health(disk["path"], disk.get("tran"), deadline), readErrors=_errors(disk["path"]))
        fd = None
        try:
            # Pin the mount used for the space measurement. If it changed
            # after the census, leave those facts unknown rather than mixing
            # the backup drive with a replacement filesystem.
            fd = os.open(MOUNT, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stat = os.fstat(fd)
            if f"{os.major(stat.st_dev)}:{os.minor(stat.st_dev)}" == mounted_id:
                space = os.fstatvfs(fd)
                result["usedBytes"] = (space.f_blocks - space.f_bfree) * space.f_frsize
                result["freeBytes"] = space.f_bavail * space.f_frsize
        except OSError:
            pass
        finally:
            if fd is not None:
                os.close(fd)
        return result
    except (OSError, runtime.Refusal, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
        result.update(ok=False, present=False, model=None, sizeBytes=None, usedBytes=None,
                      freeBytes=None, health="unknown", readErrors=None, transport=None, candidates=[],
                      firstMissingSignal="backup-drive-card-unavailable")
        return result


def main(argv=None):
    del argv
    try:
        _envelope.read(known_fields=(), max_input_bytes=65536)
        result = observe()
    except (ValueError, UnicodeError):
        result = {"ok": False, "present": False, "model": None, "sizeBytes": None,
                  "usedBytes": None, "freeBytes": None, "health": "unknown",
                  "readErrors": None, "transport": None, "candidates": [],
                  "firstMissingSignal": "backup-drive-card-unavailable"}
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
