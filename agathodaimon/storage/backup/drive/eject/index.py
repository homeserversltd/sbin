"""Safely detach the local satellite backup drive without changing its keys."""
from __future__ import annotations

import json
import os
from importlib import import_module

from agathodaimon import _envelope
from agathodaimon.storage.nas import runtime
from agathodaimon._nidus.receipt_fields import nullable_signal

verify = import_module("agathodaimon.storage.backup.drive.verify-legitimacy.index")
ROLE = "homeserver-backup-nas"
MAPPER = "/dev/mapper/" + ROLE
MOUNT = "/mnt/nas_backup"
CADUCEUS = "/usr/local/bin/caduceus"


class Refusal(Exception):
    pass


def _pause():
    if not os.path.exists(CADUCEUS):
        return False
    try:
        answer = runtime._run([CADUCEUS, "hold", "nas-backup"], input_data=b"{}",
                              timeout=30, step="backup-pid2-hold")
        if answer.returncode:
            return False
        receipt = json.loads(answer.stdout)
        return isinstance(receipt, dict) and receipt.get("ok") is True and receipt.get("held") is True
    except (runtime.Refusal, OSError, ValueError, TypeError):
        return False


def _mapper_exists():
    try:
        os.lstat(MAPPER)
    except FileNotFoundError:
        return False
    return True


def _command(argv, signal):
    try:
        completed = runtime._run(argv, timeout=180, step="backup-eject")
    except runtime.Refusal:
        raise Refusal(signal) from None
    if completed.returncode:
        raise Refusal(signal)


def _eject(result, requested):
    observed = verify.observe()
    mount = verify._backup_mount()
    opened = _mapper_exists()
    if observed.get("ok") is not True:
        raise Refusal("backup-drive-eject-unavailable")
    result.update(device=observed.get("device"), partition=observed.get("partition"),
                  mapper=MAPPER if opened else None)
    if requested is not None and (mount is not None or opened):
        if observed.get("device") != requested:
            raise Refusal("backup-drive-absent")
    if opened:
        state = runtime._mapper_state({}, {"mapper": ROLE, "partition": observed.get("partition")})
        if state.get("exists") is not True:
            raise Refusal("backup-drive-eject-failed")
        if mount is not None and mount.device_id != state.get("identity"):
            raise Refusal("backup-drive-eject-failed")
    elif mount is not None:
        # Never unmount an unrelated filesystem occupying the backup mountpoint.
        raise Refusal("backup-drive-eject-failed")

    result["pid2Paused"] = _pause()
    if mount is not None:
        _command(["/usr/bin/umount", MOUNT], "backup-drive-mount-busy")
    if verify._backup_mount() is not None:
        raise Refusal("backup-drive-mount-busy")
    if opened:
        # Revalidate the mapper and its backing immediately before closing it.
        state = runtime._mapper_state({}, {"mapper": ROLE, "partition": observed.get("partition")})
        if state.get("exists") is not True:
            raise Refusal("backup-drive-eject-failed")
        _command([runtime.CRYPTSETUP, "close", ROLE], "backup-drive-mapper-busy")
    if _mapper_exists():
        raise Refusal("backup-drive-mapper-busy")
    after = verify.observe()
    checks = after.get("checks")
    if (after.get("ok") is not True or not isinstance(checks, dict)
            or checks.get("unlocked") is not False or checks.get("mountedRw") is not False
            or verify._backup_mount() is not None):
        raise Refusal("backup-drive-eject-failed")
    result.update(ok=True, ejected=True, first_missing_signal=None)


def main(argv=None):
    del argv
    result = {"ok": False, "ejected": False, "pid2Paused": False, "device": None,
              "partition": None, "mapper": None, "mountpoint": MOUNT,
              "first_missing_signal": "backup-drive-eject-unavailable"}
    try:
        request = _envelope.read(known_fields=("device",), max_input_bytes=65536)
        device = request.payload.get("device")
        if device is not None and verify._device(device) is None:
            raise Refusal("backup-drive-request-invalid")
        if os.geteuid() != 0:
            raise Refusal("backup-drive-eject-unavailable")
        try:
            with runtime.drive_guard():
                _eject(result, device)
        except runtime.Refusal as error:
            if error.signal_name in ("sync-hold-refused-running", "agathodaimon-nas-drive-operation-running"):
                raise Refusal("backup-drive-eject-busy") from None
            raise Refusal("backup-drive-eject-unavailable") from None
    except Refusal as error:
        result["first_missing_signal"] = nullable_signal(str(error))
    except _envelope.EnvelopeError:
        result["first_missing_signal"] = "backup-drive-request-invalid"
    except Exception:
        result["first_missing_signal"] = "backup-drive-eject-failed"
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
