"""Unlock a local NAS backup drive without exporting credentials between bodies."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import time
from importlib import import_module
from pathlib import Path

from agathodaimon import _envelope
from agathodaimon.lib.keyman_export.index import MISSING_KEY, KeymanExportError, export_credential
from agathodaimon.storage.nas import runtime

verify = import_module("agathodaimon.storage.backup.drive.verify-legitimacy.index")
ROLE = "homeserver-backup-nas"
MAPPER = "/dev/mapper/" + ROLE
MOUNT = "/mnt/nas_backup"


class Refusal(Exception):
    pass


def _fail(signal):
    raise Refusal(signal)


def _census(device):
    result = runtime._run([verify.LSBLK, "--all", "--json", "--tree", "--paths", "--output",
                           "PATH,TYPE,PARTLABEL,MAJ:MIN,PTTYPE,RM,TRAN"], timeout=10, step="backup-census")
    if result.returncode:
        _fail("backup-drive-unlock-unavailable")
    rows = json.loads(result.stdout)["blockdevices"]
    parts = []
    for disk in rows:
        if disk.get("type") != "disk":
            continue
        if device is None and not (disk.get("rm") in (True, 1, "1") or disk.get("tran") == "usb"):
            continue
        for part, parent in verify._walk([disk]):
            if part.get("type") != "part" or parent is not disk:
                continue
            if device is not None and device not in (disk.get("path"), part.get("path")):
                continue
            metadata = verify._partition_metadata(part, time.monotonic() + 10)
            parts.append((disk, part, metadata))
    labelled = [row for row in parts if row[2].get("PART_ENTRY_NAME") == ROLE and
                row[2].get("PART_ENTRY_SCHEME", row[0].get("pttype")) == "gpt"]
    if not labelled:
        _fail("backup-drive-partlabel-mismatch" if device is not None and parts else "backup-drive-absent")
    if len(labelled) != 1:
        _fail("backup-drive-choice-required")
    disk, part, metadata = labelled[0]
    if metadata.get("TYPE") != "crypto_LUKS" or metadata.get("VERSION") != "2":
        _fail("backup-drive-not-luks2")
    return disk, part


def _identity(part):
    if runtime._device_identity(part["path"], "backup-partition") != part["maj:min"]:
        _fail("backup-drive-unlock-unavailable")


def _test(part, password):
    _identity(part)
    result = runtime._run([runtime.CRYPTSETUP, "open", "--test-passphrase", "--key-file", "-", "--", part["path"]],
                          input_data=password, timeout=120, step="backup-key-probe", suppress_output=True)
    if result.returncode == 0:
        return True
    if result.returncode == 2:
        return False
    _fail("backup-drive-open-failed")


def _store(password):
    previous = sys.stdin
    try:
        with io.BytesIO(password) as source, io.StringIO() as output, io.StringIO() as errors:
            sys.stdin = source
            try:
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    rc = import_module("agathodaimon.keyman.newkey.index").main(
                        ["nas_backup", "--username", "nas_backup", "--pword", "-", "--replace"])
                answer = json.loads(output.getvalue())
            finally:
                with source.getbuffer() as buffer:
                    buffer[:] = b"\0" * len(buffer)
        from agathodaimon.lib.keyman_custody.common import _scrub
        ok_key, mutation_key = _scrub({"ok": None, "mutationPerformed": None}, {password.decode("utf-8")})
        if not (isinstance(answer, dict) and answer.get(ok_key) is True
                and answer.get(mutation_key) is True and rc == (0 if ok_key == "ok" else 1)):
            _fail("backup-drive-key-store-failed")
    except (ValueError, UnicodeError, OSError, RuntimeError):
        _fail("backup-drive-key-store-failed")
    finally:
        sys.stdin = previous


def _routine():
    if not os.path.exists("/usr/local/bin/caduceus"):
        return
    envelope = {"schema": "caduceus.pid2.routine.v1", "intent_id": "satellite-nas-backup",
                "transition": "enable", "version": "1.0.0", "timestamp": "2026-12-12T00:00:00Z",
                "routine": {"routine_id": "nas-backup", "stages": [
                    {"line": "vault-opened", "needs": [{"kind": "await-mount", "path": "/vault"}]},
                    {"line": "backup-detected", "needs": [
                        {"kind": "await-line", "line": "vault-opened", "value": "true"},
                        {"kind": "await-device", "properties": {"ID_FS_TYPE": "crypto_LUKS",
                         "ID_PART_ENTRY_NAME": ROLE, "SUBSYSTEM": "block"}}]},
                    {"line": "backup-attached", "needs": [
                        {"kind": "await-line", "line": "backup-detected", "value": "true"}],
                     "do": [{"deadline_seconds": 180, "payload": {}, "staff": "storage/backup/drive/unlock"}],
                     "until": [{"kind": "await-mount", "path": MOUNT}]}]}}
    try:
        result = runtime._run(["/usr/local/bin/caduceus", "enable"], input_data=json.dumps(envelope).encode(),
                              timeout=30, step="backup-automount")
    except runtime.Refusal:
        _fail("backup-drive-automount-failed")
    if result.returncode:
        output = result.stdout + result.stderr
        if (b"caduceus-public-action-not-allowed" not in output
                and b"route-not-found" not in output and b"404 Not Found" not in output):
            _fail("backup-drive-automount-failed")
        return
    try:
        release = runtime._run(["/usr/local/bin/caduceus", "release", "nas-backup"],
                               timeout=15, step="backup-automount-release")
    except runtime.Refusal:
        _fail("backup-drive-automount-failed")
    if release.returncode:
        output = release.stdout + release.stderr
        if not any(token in output for token in (b"caduceus-public-action-not-allowed", b"route-not-found",
                                                  b"404 Not Found", b"not-found", b"not-held")):
            _fail("backup-drive-automount-failed")


def _finish(result, part):
    observed = verify.observe()
    if not observed.get("legit") or observed.get("partition") != part["path"]:
        _fail("backup-drive-not-mounted-rw")
    _routine()
    observed = verify.observe()
    if not observed.get("legit") or observed.get("partition") != part["path"]:
        _fail("backup-drive-not-mounted-rw")
    result.update(ok=True, legit=True, keyStored=Path("/vault/.keys/nas_backup.key").is_file(),
                  firstMissingSignal="none")


def main(argv=None):
    del argv
    result = {"ok": False, "legit": False, "keyStored": False, "device": None, "partition": None,
              "mapper": None, "mountpoint": MOUNT, "firstMissingSignal": "backup-drive-unlock-unavailable"}
    password = username = None
    supplied = False
    try:
        request = _envelope.read(known_fields=("device",), secret_bytes=("passphrase",), max_input_bytes=65536)
        password = request.secret_bytes.get("passphrase")
        supplied = password is not None
        device = request.payload.get("device")
        if device is not None and verify._device(device) is None:
            _fail("backup-drive-request-invalid")
        if supplied and not 1 <= len(password) <= 511:
            _fail("backup-drive-request-invalid")
        if os.geteuid() != 0:
            _fail("backup-drive-unlock-unavailable")
        with runtime.drive_guard():
            disk, part = _census(device)
            result.update(device=disk["path"], partition=part["path"], mapper=MAPPER)
            _identity(part)
            existing = verify.observe()
            if existing.get("legit") and existing.get("partition") == part["path"]:
                _finish(result, part)
            else:
                if verify._backup_mount() is not None:
                    _fail("backup-drive-not-mounted-rw")
                if supplied:
                    if not _test(part, password):
                        _fail("backup-drive-passphrase-wrong")
                    _store(password)
                else:
                    for name in ("nas_backup", "nas"):
                        try:
                            username, candidate = export_credential(name)
                        except KeymanExportError as error:
                            if error.signal == MISSING_KEY:
                                continue
                            _fail("backup-drive-unlock-unavailable")
                        try:
                            if _test(part, candidate):
                                password = candidate
                                candidate = None
                                break
                        finally:
                            if username is not None:
                                _envelope.wipe_bytes(username)
                            username = None
                            if candidate is not None:
                                _envelope.wipe_bytes(candidate)
                    if password is None:
                        try:
                            with open("/root/key/skeleton.key", "rb") as source:
                                password = bytearray(source.read(513))
                        except OSError:
                            password = bytearray()
                        if password.endswith(b"\n"):
                            del password[-1:]
                        if not password or len(password) > 511 or not _test(part, password):
                            _fail("backup-drive-passphrase-required")
                        _store(password)
                state = runtime._mapper_state({}, {"mapper": ROLE, "partition": part["path"]})
                if not state["exists"]:
                    _identity(part)
                    command = runtime._run([runtime.CRYPTSETUP, "open", "--type", "luks2", "--key-file", "-", "--", part["path"], ROLE],
                                           input_data=password, timeout=120, step="backup-open", suppress_output=True)
                    if command.returncode:
                        _fail("backup-drive-open-failed")
                    runtime._mapper_state({}, {"mapper": ROLE, "partition": part["path"]})
                filesystem = runtime._run([verify.BLKID, "--probe", "--output", "value", "--match-tag", "TYPE", "--", MAPPER],
                                          timeout=10, step="backup-filesystem")
                if filesystem.returncode or filesystem.stdout.strip() != b"xfs":
                    closed = runtime._run([runtime.CRYPTSETUP, "close", ROLE], timeout=30, step="backup-close")
                    if closed.returncode or runtime._mapper_state({}, {"mapper": ROLE, "partition": part["path"]})["exists"]:
                        _fail("backup-drive-open-failed")
                    _fail("backup-drive-not-xfs")
                os.makedirs(MOUNT, exist_ok=True)
                if not stat.S_ISDIR(os.lstat(MOUNT).st_mode):
                    _fail("backup-drive-mount-failed")
                runtime._mapper_state({}, {"mapper": ROLE, "partition": part["path"]})
                mount = runtime._run(["/usr/bin/mount", "-t", "xfs", "-o", "rw", "--", MAPPER, MOUNT],
                                     timeout=30, step="backup-mount")
                if mount.returncode:
                    _fail("backup-drive-mount-failed")
                _finish(result, part)
    except Refusal as error:
        result["firstMissingSignal"] = str(error)
    except _envelope.EnvelopeError:
        result["firstMissingSignal"] = "backup-drive-request-invalid"
    except Exception:
        pass
    finally:
        if password is not None:
            _envelope.wipe_bytes(password)
        if username is not None:
            _envelope.wipe_bytes(username)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
