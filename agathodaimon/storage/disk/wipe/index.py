"""Wipe a disk only after checking block identity, mounts and holders."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Sequence

from agathodaimon import _envelope
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon.storage.drive._resolve import SYSTEM_CRITICAL
from agathodaimon.storage.nas import runtime
from agathodaimon._nidus.receipt_fields import nullable_signal

WIPEFS = "/usr/sbin/wipefs"
_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MEMORY_FS = frozenset({"tmpfs", "ramfs", "devtmpfs"})
_MULTI_DEVICE_FS = frozenset({"btrfs", "bcachefs", "zfs"})


class Refusal(ValueError):
    def __init__(self, signal: str, failed_step: str | None = None, return_code: int | None = None):
        super().__init__(signal)
        self.signal = signal
        self.failed_step = failed_step
        self.return_code = return_code


def _run(argv: Sequence[str]) -> None:
    try:
        result = nidus_run(argv, stdin=subprocess.DEVNULL, text=False, timeout=None)
    except OSError:
        raise Refusal("agathodaimon-disk-command-start-refused", "wipefs") from None
    if result.returncode != 0:
        raise Refusal("agathodaimon-disk-wipe-refused", "wipefs", result.returncode)


def _receipt(action: str, planned: bool, commands: list[list[str]], **extra: Any) -> dict[str, Any]:
    return {"ok": True, "action": action, "planned": planned,
            "mutation_performed": not planned, "commands": commands, "first_missing_signal": None, **extra}


def _fail(signal: str, failed_step: str | None = None, return_code: int | None = None) -> dict[str, Any]:
    failure = {"ok": False, "action": "unknown", "planned": False,
               "mutation_performed": False, "commands": [], "first_missing_signal": nullable_signal(signal)}
    if failed_step is not None:
        failure["failedStep"] = failed_step
    if return_code is not None:
        failure["returnCode"] = return_code
    return failure


def _device(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/dev/") or "\x00" in value or "/" in value[5:] or not _COMPONENT.fullmatch(value[5:]):
        raise Refusal("agathodaimon-disk-device-invalid")
    return value


def _swap_preflight(component: set[str]) -> None:
    try:
        rows = runtime.runtime_path("/proc/swaps").read_text(encoding="utf-8").splitlines()
        if not rows or rows[0].split() != ["Filename", "Type", "Size", "Used", "Priority"]:
            raise ValueError("invalid swap table")
        for row in rows[1:]:
            source, kind, _size, _used, _priority = row.split()
            source = runtime.MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), source)
            if kind == "partition":
                identity = runtime._device_identity(source, "swap-preflight")
            elif kind == "file":
                device = runtime.runtime_path(source).stat().st_dev
                identity = f"{os.major(device)}:{os.minor(device)}"
            else:
                raise ValueError("invalid swap source")
            if identity in component:
                raise Refusal("agathodaimon-disk-wipe-refused", "swap-preflight")
    except Refusal:
        raise
    except (OSError, ValueError, runtime.Refusal):
        raise Refusal("agathodaimon-disk-wipe-refused", "swap-preflight") from None


def _configured_source(source: str) -> str:
    source = runtime.MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), source)
    if source.startswith("/dev/"):
        path = source
    else:
        tag, separator, value = source.partition("=")
        dirs = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel"}
        if not separator or tag not in dirs or not value or "/" in value:
            raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-unobservable")
        path = f"/dev/disk/{dirs[tag]}/{value}"
    try:
        return runtime._device_identity(path, "protected-device-preflight")
    except runtime.Refusal:
        # A missing /dev link is not proof that the backing disk is absent.
        raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-unobservable") from None


def _table_rows(table: str, minimum_fields: int) -> list[list[str]]:
    try:
        text = runtime.runtime_path(f"/etc/{table}").read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError):
        raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-unobservable") from None
    rows = [line.split("#", 1)[0].split() for line in text.splitlines()]
    if any(row and len(row) < minimum_fields for row in rows):
        raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-unobservable")
    return [row for row in rows if row]


def _configured_system_preflight(component: set[str], paths: dict[str, str]) -> None:
    # Keep configured system and vault backing protected even when not mounted.
    configured_mappers = set()
    sources = []
    for name, source, *_ in _table_rows("crypttab", 2):
        configured_mappers.add("/dev/mapper/" + name)
        sources.append(source)
    for source, target, filesystem, *_ in _table_rows("fstab", 3):
        if (target in SYSTEM_CRITICAL or target.startswith("/vault/")) and filesystem not in _MEMORY_FS:
            if source not in configured_mappers:
                sources.append(source)
    for source in sources:
        identity = _configured_source(source)
        if identity not in paths:
            raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-unobservable")
        if identity in component:
            raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-preflight")


def _preflight(device: str) -> None:
    try:
        identity = runtime._device_identity(device, "device-identity")
        graph, paths = runtime._block_graph()
        component = runtime._component(graph, identity)
        for mount in runtime._mountinfo():
            target = mount["target"]
            protected = target in SYSTEM_CRITICAL or target.startswith("/vault/")
            mounted = mount["dev"]
            # Filesystems with a synthetic mount dev number can still name
            # their block source (including a /dev alias) in mountinfo.
            if mounted not in paths and mount["source"].startswith("/dev/"):
                try:
                    mounted = runtime._device_identity(mount["source"], "mount-preflight")
                except runtime.Refusal as error:
                    if error.signal_name != "agathodaimon-nas-block-device-required":
                        raise
            if mounted in component:
                step = "protected-mount-preflight" if protected else "mount-preflight"
                raise Refusal("agathodaimon-disk-wipe-refused", step)
            # A single synthetic source does not identify all devices of a
            # multi-device filesystem; an opaque system mount proves no backing.
            if (mount["fstype"] in _MULTI_DEVICE_FS
                    or (protected and mounted not in paths and mount["fstype"] not in _MEMORY_FS)):
                raise Refusal("agathodaimon-disk-wipe-refused", "mount-backing-unobservable")
        _swap_preflight(component)
        _configured_system_preflight(component, paths)
        for member in sorted(component):
            node = runtime._safe_resolve(runtime.runtime_path(runtime.SYS_DEV_BLOCK) / member, "holder-preflight")
            if runtime._list_holders(member) or (node / "dm").is_dir():
                raise Refusal("agathodaimon-disk-wipe-refused", "holder-preflight")
        if runtime._device_identity(device, "device-identity") != identity:
            raise Refusal("agathodaimon-disk-wipe-refused", "device-identity")
    except runtime.Refusal as error:
        raise Refusal("agathodaimon-disk-wipe-refused", error.step, error.return_code) from None
    except (OSError, UnicodeError):
        raise Refusal("agathodaimon-disk-wipe-refused", "disk-safety-preflight") from None


def wipe_disk(payload: dict[str, Any], planned: bool) -> dict[str, Any]:
    device = _device(payload.get("device"))
    commands = [[WIPEFS, "-a", device]]
    if planned:
        _preflight(device)
        return _receipt("wipe", True, commands, device=device, target=device)
    # Do not elevate only the final command after an unprivileged check. Hold
    # the same drive guard as NAS work through both the check and the act.
    if os.geteuid() != 0:
        raise Refusal("agathodaimon-disk-wipe-refused", "root-preflight")
    try:
        if "AGATHODAIMON_SCRATCH_ROOT" in os.environ:
            _preflight(device)
            raise Refusal("agathodaimon-disk-wipe-refused", "scratch-wipe-refused")
        with runtime.drive_guard():
            _preflight(device)
            _run(commands[0])
    except runtime.Refusal as error:
        raise Refusal("agathodaimon-disk-wipe-refused", error.step, error.return_code) from None
    return _receipt("wipe", False, commands, device=device, target=device)


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    request = None
    try:
        request = _envelope.read_fields("device", "dry-run")
        planned = request.payload.get("dry-run", False)
        if not isinstance(planned, bool):
            raise Refusal("agathodaimon-disk-planned-invalid")
        receipt = wipe_disk(request.payload, planned)
    except _envelope.EnvelopeError:
        receipt = _fail("agathodaimon-disk-request-invalid")
    except Refusal as error:
        receipt = _fail(error.signal, error.failed_step, error.return_code)
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
