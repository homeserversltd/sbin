"""Read SMART and the kernel's I/O error count for one disk."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

from agathodaimon import _envelope
from agathodaimon._nidus.run import run
from agathodaimon.storage.drive._resolve import SYSTEM_CRITICAL
from agathodaimon.storage.nas import runtime
from agathodaimon._nidus.receipt_fields import nullable_signal

_DEVICE = re.compile(r"/dev/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SMARTCTL = "/usr/sbin/smartctl"


def _read(argv, *, timeout):
    return run(runtime.command_argv(argv), stdin=subprocess.DEVNULL,
               text=False, timeout=timeout, kill_group=True)


def _whole_disk(device):
    identity = runtime._device_identity(device, "device-identity")
    result = _read(["/usr/bin/lsblk", "--json", "--list", "--paths", "--output",
                    "PATH,TYPE,MAJ:MIN,PKNAME,MODEL,SERIAL,TRAN"], timeout=4)
    if result.returncode != 0:
        raise ValueError("block census failed")
    rows = json.loads(result.stdout)["blockdevices"]
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("invalid block census")
    selected = [row for row in rows if row.get("maj:min") == identity]
    if len(selected) != 1:
        raise runtime.Refusal("agathodaimon-nas-device-unobservable", "device-census")
    disk = selected[0]
    if disk.get("type") == "part":
        parent = disk.get("pkname")
        if isinstance(parent, str) and not parent.startswith("/dev/"):
            parent = "/dev/" + parent
        disks = [row for row in rows if row.get("path") == parent]
        disk = disks[0] if len(disks) == 1 else {}
    whole = disk.get("path")
    if (disk.get("type") != "disk" or not isinstance(whole, str)
            or _DEVICE.fullmatch(whole) is None):
        raise runtime.Refusal("agathodaimon-nas-block-device-required", "whole-disk")
    disk_id = runtime._device_identity(whole, "whole-disk")
    if disk_id != disk.get("maj:min"):
        raise runtime.Refusal("agathodaimon-nas-device-unobservable", "whole-disk")
    graph, paths = runtime._block_graph()
    component = runtime._component(graph, disk_id)
    if identity not in component:
        raise runtime.Refusal("agathodaimon-nas-device-unobservable", "whole-disk")
    for mount in runtime._mountinfo():
        target = mount["target"]
        if target not in SYSTEM_CRITICAL and not target.startswith("/vault/"):
            continue
        mount_id = mount["dev"]
        if mount_id not in paths and mount["source"].startswith("/dev/"):
            try:
                mount_id = runtime._device_identity(mount["source"], "system-disk")
            except runtime.Refusal as error:
                if error.signal_name != "agathodaimon-nas-block-device-required":
                    raise
        if mount_id in component:
            raise runtime.Refusal("agathodaimon-disk-system-device-refused", "system-disk")
    return disk


def _get(data, *keys):
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _int(data, *keys):
    value = _get(data, *keys)
    return value if type(value) is int else None


def _smart(disk, transport):
    deadline = time.monotonic() + 12
    partial = {}
    # Some SAT bridges expose attributes but reject the SMART STATUS command.
    options = ("-d", "sat", "-A", "-j") if transport == "usb" else ("-H", "-A", "-j")
    for args in (options, ("-H", "-j")):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = _read([_SMARTCTL, *args, disk], timeout=min(6, remaining))
        except FileNotFoundError:
            return partial, bool(partial), None, "smartctl is not installed."
        except runtime.Refusal as error:
            if error.signal_name == "agathodaimon-nas-command-unavailable":
                return partial, bool(partial), None, "smartctl is not available."
            raise
        except (OSError, subprocess.TimeoutExpired):
            continue
        # smartctl returns a bitmask, not a conventional success/failure code.
        # Bits 0 and 1 mean the request or device open failed; health bits are data.
        if not 0 <= result.returncode <= 255 or result.returncode & 0x03:
            continue
        try:
            data = json.loads(result.stdout)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(data, dict) or _get(data, "smart_support", "available") is False:
            continue
        table = _get(data, "ata_smart_attributes", "table")
        if _get(data, "smart_support", "available") is True or (isinstance(table, list) and table):
            partial = {**partial, **data}
        passed = _get(data, "smart_status", "passed")
        if result.returncode & 0x18:
            passed = False
        elif type(passed) is not bool and isinstance(table, list) and table and all(
                type(_get(row, "flags", "prefailure")) is bool
                and isinstance(_get(row, "when_failed"), str) for row in table):
            passed = not any(_get(row, "flags", "prefailure") and row["when_failed"] == "now" for row in table)
        if type(passed) is bool:
            summary = "SMART health check passed." if passed else "SMART reports a drive health failure."
            return {**partial, **data}, True, passed, summary
    if partial:
        return partial, True, None, "The drive exposes SMART but did not report a health result."
    return {}, False, None, "SMART health is not available from this drive or its connection."


def _io_errors(whole):
    try:
        text = runtime.runtime_path(f"/sys/block/{whole[5:]}/device/ioerr_cnt").read_text(encoding="ascii").strip()
        return int(text, 16) if re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]+", text) else None
    except (OSError, ValueError, UnicodeError):
        return None


def observe(device):
    if not isinstance(device, str) or _DEVICE.fullmatch(device) is None:
        return {"ok": False, "first_missing_signal": "agathodaimon-disk-device-invalid"}
    if os.geteuid() != 0:
        return {"ok": False, "first_missing_signal": "agathodaimon-disk-root-required"}
    try:
        disk = _whole_disk(device)
        whole = disk["path"]
        info = {key: disk.get(column) if isinstance(disk.get(column), str) else None
                for key, column in (("model", "model"), ("serial", "serial"), ("transport", "tran"))}
        errors = _io_errors(whole)
        data, supported, passed, summary = _smart(whole, info["transport"])
        if passed is None:
            status = "unavailable"
        else:
            status = "passed" if passed else "failed"
        if errors is not None:
            summary += f" The kernel reports {errors} I/O {'error' if errors == 1 else 'errors'}."
        table = _get(data, "ata_smart_attributes", "table")
        reallocated = None
        if isinstance(table, list):
            reallocated = next((_int(row, "raw", "value") for row in table if _get(row, "id") == 5), None)
        return {"ok": True, "device": device, "wholeDisk": whole, **info, "status": status,
                "smartSupported": supported, "smartPassed": passed,
                "temperatureC": _int(data, "temperature", "current"),
                "powerOnHours": _int(data, "power_on_time", "hours"),
                "reallocatedSectors": reallocated, "ioErrorCount": errors,
                "summary": summary, "first_missing_signal": None}
    except runtime.Refusal as error:
        signal = {
            "agathodaimon-nas-device-unobservable": "agathodaimon-disk-device-unobservable",
            "agathodaimon-nas-block-device-required": "agathodaimon-disk-block-device-required",
            "agathodaimon-disk-system-device-refused": "agathodaimon-disk-system-device-refused",
            "agathodaimon-nas-command-unavailable": "agathodaimon-disk-command-start-refused",
        }.get(error.signal_name, "agathodaimon-disk-command-failed")
    except subprocess.TimeoutExpired:
        signal = "agathodaimon-disk-command-timeout"
    except OSError:
        signal = "agathodaimon-disk-command-start-refused"
    except (ValueError, KeyError, UnicodeError):
        signal = "agathodaimon-disk-command-failed"
    return {"ok": False, "first_missing_signal": nullable_signal(signal)}


def main(argv=None):
    del argv
    request = None
    try:
        request = _envelope.read_fields("device")
        receipt = observe(request.payload.get("device"))
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "agathodaimon-disk-request-invalid"}
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1
