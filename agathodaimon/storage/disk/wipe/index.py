"""Wipe a disk only after checking block identity, mounts and holders."""
from __future__ import annotations

from contextlib import nullcontext
import json
import os
import re
import subprocess
from typing import Any, Sequence

from agathodaimon import _envelope
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon.storage.drive._resolve import SYSTEM_CRITICAL
from agathodaimon.storage.nas import runtime

WIPEFS = "/usr/sbin/wipefs"
_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_STEP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")


class Refusal(ValueError):
    def __init__(self, signal: str, failed_step: str | None = None, return_code: int | None = None):
        super().__init__(signal)
        self.signal = signal
        self.failed_step = failed_step
        self.return_code = return_code


def _sudo(argv: Sequence[str]) -> list[str]:
    return list(argv) if os.geteuid() == 0 else ["sudo", "-n", *argv]


def _step_name(argv: list[str]) -> str:
    index = 2 if len(argv) > 2 and argv[:2] == ["sudo", "-n"] else 0
    executable = os.path.basename(argv[index]) if len(argv) > index else "unknown"
    return executable if _SAFE_STEP.fullmatch(executable) else "unknown"


def _run(argv: Sequence[str]) -> subprocess.CompletedProcess[Any]:
    try:
        return nidus_run(argv, stdin=subprocess.DEVNULL, text=False, timeout=None)
    except OSError:
        raise Refusal("agathodaimon-disk-command-start-refused", _step_name(list(argv))) from None


def _receipt(action: str, planned: bool, commands: list[list[str]], **extra: Any) -> dict[str, Any]:
    return {"ok": True, "action": action, "planned": planned,
            "mutationPerformed": not planned, "commands": commands, "firstMissingSignal": "none", **extra}


def _fail(signal: str, failed_step: str | None = None, return_code: int | None = None) -> dict[str, Any]:
    failure = {"ok": False, "action": "unknown", "planned": False,
               "mutationPerformed": False, "commands": [], "firstMissingSignal": signal}
    if failed_step is not None:
        failure["failedStep"] = failed_step
    if return_code is not None:
        failure["returnCode"] = return_code
    return failure


def _device(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/dev/") or "\x00" in value or "/" in value[5:] or not _COMPONENT.fullmatch(value[5:]):
        raise Refusal("agathodaimon-disk-device-invalid")
    return value


def _check(result: subprocess.CompletedProcess[Any], signal: str,
           argv: list[str]) -> subprocess.CompletedProcess[Any]:
    if result.returncode != 0:
        raise Refusal(signal, _step_name(argv), int(result.returncode))
    return result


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


def _configured_source(source: str) -> str | None:
    if source.startswith("/dev/"):
        path = source
    else:
        tag, separator, value = source.partition("=")
        dirs = {"UUID": "by-uuid", "LABEL": "by-label", "PARTUUID": "by-partuuid", "PARTLABEL": "by-partlabel"}
        if not separator or tag not in dirs or not value or "/" in value:
            return None
        path = f"/dev/disk/{dirs[tag]}/{value}"
    try:
        runtime.runtime_path(path).stat()
    except FileNotFoundError:
        return None  # A configured inactive device can be physically absent.
    return runtime._device_identity(path, "protected-device-preflight")


def _configured_system_preflight(component: set[str]) -> None:
    # Keep configured system and vault backing protected even when not mounted.
    for table in ("fstab", "crypttab"):
        try:
            lines = runtime.runtime_path(f"/etc/{table}").read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            continue
        except (OSError, UnicodeError):
            raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-preflight") from None
        for line in lines:
            fields = line.split("#", 1)[0].split()
            if len(fields) < 2:
                continue
            if table == "fstab":
                source, target = fields[:2]
                if target not in SYSTEM_CRITICAL and not target.startswith("/vault/"):
                    continue
            else:
                source = fields[1]
            source = runtime.MOUNT_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), source)
            if _configured_source(source) in component:
                raise Refusal("agathodaimon-disk-wipe-refused", "protected-device-preflight")


def _preflight(device: str) -> None:
    try:
        identity = runtime._device_identity(device, "device-identity")
        graph, paths = runtime._block_graph()
        component = runtime._component(graph, identity)
        for mount in runtime._mountinfo():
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
                target = mount["target"]
                step = "protected-mount-preflight" if target in SYSTEM_CRITICAL or target.startswith("/vault/") else "mount-preflight"
                raise Refusal("agathodaimon-disk-wipe-refused", step)
        _swap_preflight(component)
        _configured_system_preflight(component)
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
    commands = [_sudo([WIPEFS, "-a", device])]
    if planned:
        _preflight(device)
        return _receipt("wipe", True, commands, device=device, target=device)
    # This runner is live-only; synthetic observations can authorize a plan,
    # never a live wipe. Root staff serialize the preflight and act with NAS work.
    try:
        if "AGATHODAIMON_SCRATCH_ROOT" in os.environ:
            _preflight(device)
            raise Refusal("agathodaimon-disk-wipe-refused", "scratch-wipe-refused")
        guard = runtime.drive_guard() if os.geteuid() == 0 else nullcontext()
        with guard:
            _preflight(device)
            _check(_run(commands[0]), "agathodaimon-disk-wipe-refused", commands[0])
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
