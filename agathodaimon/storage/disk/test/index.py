"""Start one detached, guarded block-device test."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from typing import Any, Sequence
from urllib.request import ProxyHandler, Request, build_opener

from agathodaimon import _envelope
from agathodaimon._deed import _NoRedirect, send
from agathodaimon._nidus.run import run
from agathodaimon._nidus import unit
from agathodaimon.storage.nas import runtime

_MAX_INPUT_BYTES = 64 * 1024
# Keep the existing hand help and refusal hints; these are the disk-test door's fields.
_REQUEST_FIELDS = ("device", "test_type")
_UNIT = "agathodaimon-disk-test.service"
_ACTIVE = {"activating", "active", "deactivating", "reloading"}
_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*$")
_TEST_TYPES = {"smart", "surface", "fsck", "quick", "full"}
_PRIMITIVES = {
    "smart": ["smart"],
    "surface": ["surface"],
    "fsck": ["fsck"],
    "quick": ["smart", "fsck"],
    "full": ["smart", "surface", "fsck"],
}
_PROBE_ERRORS = (OSError, ValueError, RecursionError, subprocess.SubprocessError)


class Refusal(ValueError):
    def __init__(self, signal: str, **details: Any):
        super().__init__(signal)
        self.signal = signal
        self.details = details


def _refuse(signal: str, **details: Any) -> int:
    print(json.dumps({"ok": False, "firstMissingSignal": signal, **details}, separators=(",", ":")))
    return 1


def _request_object() -> dict[str, Any]:
    try:
        request = _envelope.read(known_fields=_REQUEST_FIELDS, max_input_bytes=_MAX_INPUT_BYTES)
    except _envelope.EnvelopeError as error:
        signal = ("disk-test-request-too-large" if str(error) == "agathodaimon-envelope-input-too-large"
                  else "disk-test-request-invalid")
        raise Refusal(signal) from error
    except RecursionError as error:
        raise Refusal("disk-test-request-invalid") from error

    # The door sends a payload; preserve the legacy flat and nested objects too.
    if "payload" not in request.value:
        return request.value if request.envelope else request.payload
    payload = request.value["payload"]
    if not isinstance(payload, dict):
        raise Refusal("disk-test-request-invalid")
    return request.payload if request.envelope else payload


def _device_form(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/dev/") or not _SEGMENT.fullmatch(value[5:]):
        raise Refusal("disk-test-device-invalid")
    return value


def _is_block_device(path: str) -> bool:
    if not path.startswith("/dev/") or any(not _SEGMENT.fullmatch(part) for part in path[5:].split("/")):
        return False
    try:
        resolved = Path(path).resolve(strict=True)
        segments = resolved.relative_to(Path("/dev")).parts
        return (bool(segments) and all(_SEGMENT.fullmatch(part) for part in segments)
                and stat.S_ISBLK(resolved.stat().st_mode))
    except (OSError, RuntimeError, ValueError):
        return False


def _device_path(value: Any) -> str:
    value = _device_form(value)
    if not _is_block_device(value):
        raise Refusal("disk-test-device-invalid")
    return value


def _mode(value: Any) -> str:
    if not isinstance(value, str) or value not in _TEST_TYPES:
        raise Refusal("disk-test-test-type-invalid")
    return value


def _holder() -> tuple[str, str]:
    try:
        result = unit.systemctl("show", _UNIT, "--property=ActiveState", "--property=Description")
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if result.returncode or not fields.get("ActiveState") or "Description" not in fields:
            raise ValueError("unobservable unit")
        return fields["ActiveState"], fields["Description"]
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise Refusal("disk-test-start-unobservable") from error


def _running(description: str, device: str) -> Refusal:
    parts = description.split()
    running_device, running_mode = (parts[1], parts[2]) if len(parts) == 3 and parts[0] == "disk-test" else (None, None)
    return Refusal("disk-test-already-running", device=device, runningDevice=running_device, runningMode=running_mode)


def _mounted(device: str) -> None:
    try:
        result = run(["lsblk", "-J", "-o", "NAME,PATH,MOUNTPOINTS", device], timeout=30)
        if result.returncode:
            raise ValueError("lsblk failed")
        tree = json.loads(result.stdout)
        nodes = tree["blockdevices"]
        if not isinstance(nodes, list) or len(nodes) != 1:
            raise ValueError("missing device tree")
        mounted = []
        def visit(node: Any) -> None:
            if not isinstance(node, dict) or not isinstance(node.get("name"), str) or not isinstance(node.get("path"), str):
                raise ValueError("invalid node")
            points = node.get("mountpoints")
            if not isinstance(points, list) or any(p is not None and not isinstance(p, str) for p in points):
                raise ValueError("invalid mountpoints")
            for point in points:
                if point:
                    mounted.append({"node": node["path"], "mountpoint": point})
            children = node.get("children", [])
            if not isinstance(children, list):
                raise ValueError("invalid children")
            for child in children:
                visit(child)
        visit(nodes[0])
        if nodes[0]["path"] != device and Path(nodes[0]["path"]).resolve() != Path(device).resolve():
            raise ValueError("wrong device")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        raise Refusal("disk-test-device-unobservable", device=device) from error
    if mounted:
        raise Refusal("disk-test-device-mounted", device=device, mounted=mounted)


def _check_imports(device: str) -> None:
    try:
        # The import safety check uses the fixed system tool.
        result = unit.systemctl("list-units", "--type=service", "--state=active",
                                "--no-legend", "--no-pager", "--plain", "homeserver-nas-import-*",
                                runner=lambda argv: run(["/usr/bin/systemctl", *argv[1:]], timeout=30),
                                timeout=30)
        if result.returncode:
            raise ValueError("systemctl failed")
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) < 4 or not fields[0].startswith("homeserver-nas-import-") or not fields[0].endswith(".service") or fields[2] != "active":
                raise ValueError("invalid unit census")
            raise Refusal("disk-test-import-running", device=device)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if isinstance(error, Refusal):
            raise
        raise Refusal("disk-test-command-failed", device=device) from error


def _deed(device: str, started: float, ok: bool, signal: str) -> None:
    recorded = send("sbin", "disk-test", ok, target=Path(device).name, duration_ms=int((time.monotonic() - started) * 1000), signal=signal)
    print("disk-test-deed recorded" if recorded else "disk-test-deed unrecorded", file=sys.stderr)


def _lsblk_node(device: str, columns: str, *, node_only: bool = False) -> dict[str, Any]:
    # Without NAME, lsblk emits descendants as extra rows unless dependencies are disabled.
    argv = ["lsblk", "-J", "-d"] if node_only else ["lsblk", "-J"]
    result = run([*argv, "-o", columns, device], timeout=30)
    if result.returncode:
        raise ValueError("lsblk failed")
    tree = json.loads(result.stdout)
    nodes = tree.get("blockdevices") if isinstance(tree, dict) else None
    if not isinstance(nodes, list) or len(nodes) != 1 or not isinstance(nodes[0], dict):
        raise ValueError("missing device node")
    return nodes[0]


def _text_field(node: dict[str, Any], key: str) -> str | None:
    value = node.get(key)
    return (value.strip() or None) if isinstance(value, str) else None


def _drive_identity(device: str) -> dict[str, str | None]:
    node = _lsblk_node(device, "NAME,PATH,TYPE,FSTYPE,SERIAL,WWN,UUID,PARTUUID,PKNAME")
    serial, wwn = _text_field(node, "serial"), _text_field(node, "wwn")
    uuid, partuuid = _text_field(node, "uuid"), _text_field(node, "partuuid")
    parent_name = _text_field(node, "pkname")
    whole_disk = device
    if parent_name is not None:
        whole_disk = _device_form(f"/dev/{parent_name}")
        if serial is None or wwn is None:
            try:
                parent = _lsblk_node(whole_disk, "SERIAL,WWN", node_only=True)
            except _PROBE_ERRORS:
                # The parent path is known even when it has no readable hardware IDs.
                parent = {}
            serial = serial or _text_field(parent, "serial")
            wwn = wwn or _text_field(parent, "wwn")
    return {"driveId": serial or wwn or partuuid or uuid or Path(device).name,
            "serial": serial, "wwn": wwn, "uuid": uuid, "partuuid": partuuid,
            "wholeDisk": whole_disk}


def _smart(whole_disk: str, mode: str) -> tuple[bool | None, str | None]:
    try:
        rc = run(["smartctl", "-H", whole_disk], timeout=120).returncode
    except FileNotFoundError:
        rc = None
    if rc is not None:
        if rc < 0:
            return False, "disk-test-command-failed"
        if rc & 8:
            return False, "disk-test-smart-failed"
        if rc == 0:
            return True, None
    if mode == "smart":
        return False, "disk-test-smart-unsupported"
    return None, None


def _read_only_check(argv: list[str]) -> bool:
    return run(argv, stdin=subprocess.DEVNULL, discard_stdout=True,
               discard_stderr=True, timeout=None).returncode == 0


def _surface(device: str) -> tuple[bool, str | None]:
    ok = _read_only_check(["badblocks", "-sv", device])
    return ok, None if ok else "disk-test-surface-failed"


def _crypt_child(device: str) -> str | None:
    children = _lsblk_node(device, "NAME,PATH,TYPE,FSTYPE").get("children", [])
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict) and child.get("type") == "crypt":
                path = child.get("path")
                if isinstance(path, str) and _is_block_device(path):
                    return path
    return None


def _fsck(device: str) -> tuple[bool, str | None]:
    fs_target = device
    if run(["cryptsetup", "isLuks", device], timeout=30).returncode == 0:
        child = _crypt_child(device)
        if child is None:
            return False, "disk-test-luks-locked"
        fs_target = child
    fstype = _text_field(_lsblk_node(fs_target, "FSTYPE", node_only=True), "fstype")
    if fstype == "xfs":
        argv = ["xfs_repair", "-n", fs_target]
    elif fstype in ("ext2", "ext3", "ext4"):
        argv = ["e2fsck", "-fn", fs_target]
    else:
        return False, "disk-test-fs-unsupported"
    ok = _read_only_check(argv)
    return ok, None if ok else "disk-test-fsck-failed"


def _post_record(payload: dict[str, Any]) -> tuple[bool, bool]:
    base_url = os.environ.get("CADUCEUS_BASE_URL", "http://127.0.0.1:3014").rstrip("/")
    try:
        request = Request(f"{base_url}/api/v1/storage/disk/test/record",
                          data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                          headers={"Content-Type": "application/json"}, method="POST")
        with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                return False, False
            raw = response.read(_MAX_INPUT_BYTES + 1)
        if len(raw) > _MAX_INPUT_BYTES:
            return False, False
        receipt = json.loads(raw)
    except (OSError, HTTPException, ValueError, RecursionError):
        return False, False
    if not isinstance(receipt, dict):
        return False, False
    return receipt.get("recorded") is True, receipt.get("deedRecorded") is True


def _worker(device: str, mode: str) -> int:
    started = time.monotonic()
    try:
        _device_form(device)
        _mode(mode)
        if os.geteuid() != 0:
            raise Refusal("disk-test-root-required")
    except Refusal as error:
        _deed(device, started, False, error.signal)
        return 1

    primitives: list[str] = []
    payload: dict[str, Any] = {"device": device, "mode": mode, "primitives": primitives,
                               "driveId": Path(device).name, "serial": None, "wwn": None,
                               "uuid": None, "partuuid": None,
                               "smartOk": None, "surfaceOk": None, "fsckOk": None}
    first_failure_signal = None
    try:
        _device_path(device)
        identity = _drive_identity(device)
        whole_disk = identity.pop("wholeDisk") or device
        payload.update(identity)
        if mode != "smart":
            _mounted(device)
    except Refusal as error:
        first_failure_signal = error.signal
    except _PROBE_ERRORS:
        first_failure_signal = "disk-test-command-failed"
    else:
        for primitive in _PRIMITIVES[mode]:
            primitives.append(primitive)
            try:
                if primitive == "smart":
                    passed, failure = _smart(whole_disk, mode)
                elif primitive == "surface":
                    passed, failure = _surface(device)
                else:
                    passed, failure = _fsck(device)
            except _PROBE_ERRORS:
                passed, failure = False, "disk-test-command-failed"
            payload[f"{primitive}Ok"] = passed
            first_failure_signal = first_failure_signal or failure

    ok = first_failure_signal is None
    signal = first_failure_signal or "none"
    payload.update(ok=ok, signal=signal,
                   durationMs=max(0, int((time.monotonic() - started) * 1000)),
                   testedAt=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    recorded, deed_recorded = _post_record(payload)
    if not (recorded and deed_recorded):
        _deed(device, started, ok, signal)
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    # Retain the refusal of stray words; no argv can select a stop action.
    if argv:
        return _refuse("disk-test-request-invalid")
    started = time.monotonic()
    device = None
    try:
        payload = _request_object()
        if "device" not in payload or "test_type" not in payload:
            raise Refusal("disk-test-request-invalid")
        device = _device_form(payload["device"])
        mode = _mode(payload["test_type"])
        if os.geteuid() != 0:
            raise Refusal("disk-test-root-required", device=device)
        _device_path(device)
        with runtime.drive_guard():
            state, description = _holder()
            if state in _ACTIVE:
                raise _running(description, device)
            _check_imports(device)
            if mode != "smart":
                _mounted(device)
            try:
                result = run(["/usr/bin/systemd-run", "--unit=agathodaimon-disk-test", "--collect", f"--description=disk-test {device} {mode}", "--property=Type=exec", "--working-directory=/usr/local/sbin", "--", sys.executable, "-m", "agathodaimon.storage.disk.test.index", "--worker", device, mode], timeout=30)
            except (OSError, subprocess.SubprocessError):
                result = None
            if result is None or result.returncode:
                try:
                    state, description = _holder()
                    if state in _ACTIVE and description.split()[:2] == ["disk-test", device]:
                        raise _running(description, device)
                except Refusal as error:
                    if error.signal == "disk-test-already-running":
                        raise
                _deed(device, started, False, "disk-test-start-refused")
                raise Refusal("disk-test-start-refused", device=device)
            state, description = _holder()
            if state != "active":
                raise Refusal("disk-test-start-unobservable", device=device)
        print(json.dumps({"ok": True, "started": True, "unit": _UNIT, "device": device,
                          "mode": mode, "primitives": _PRIMITIVES[mode],
                          "firstMissingSignal": "none"}, separators=(",", ":")))
        return 0
    except runtime.Refusal as error:
        if error.signal_name == "agathodaimon-nas-drive-operation-running":
            signal = "disk-test-drive-operation-running"
        elif error.signal_name.startswith("agathodaimon-nas-command-"):
            signal = "disk-test-command-failed"
        else:
            signal = "disk-test-guard-unavailable"
        return _refuse(signal, device=device)
    except Refusal as error:
        details = dict(error.details)
        if device is not None:
            details.setdefault("device", device)
        return _refuse(error.signal, **details)


if __name__ == "__main__":
    # systemd-run starts this private child directly, never through the stop.
    args = sys.argv[1:]
    if len(args) == 3 and args[0] == "--worker":
        raise SystemExit(_worker(args[1], args[2]))
    raise SystemExit(main(args))
