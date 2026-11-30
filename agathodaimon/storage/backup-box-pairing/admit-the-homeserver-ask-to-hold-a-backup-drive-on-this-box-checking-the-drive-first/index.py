"""Admit a HomeServer ask after checking and, if needed, seating a drive."""
import io
import json
import os
import re
import subprocess
import time
from contextlib import redirect_stderr

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon.storage.backup.drive.ask import index as drive_ask
from agathodaimon.storage.backup.mirror.pull import index as pull
from agathodaimon.storage.nas import deed
from agathodaimon.storage.nas.setup import _setup
from agathodaimon.storage.nas.setup.prefire import index as prefire

REQUEST_ROUTE = "/api/v1/storage/backup-box-pairing/add-a-pending-member-for-a-lan-box-that-requests-pairing"
STATUS_ROUTE = "/api/v1/storage/backup-box-pairing/status-one-pair-member-named-by-mac-and-credential-in-the-payload"
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
DEVICE = re.compile(r"/dev/[A-Za-z0-9._-]{1,128}\Z")


def refusal(signal, stage=None):
    result = {"ok": False, "firstMissingSignal": signal, "flashed": False}
    if stage is not None:
        result["failedStage"] = stage
    return result


def disk_census():
    result = subprocess.run(["/usr/bin/lsblk", "--json", "--paths", "--tree", "--output",
                             "PATH,TYPE,RM,TRAN,MOUNTPOINTS"], capture_output=True,
                            timeout=15, check=False)
    if result.returncode:
        raise ValueError("nas-prefire-unavailable")
    tree = json.loads(result.stdout)
    rows = tree["blockdevices"]
    if not isinstance(rows, list):
        raise ValueError("nas-prefire-unavailable")
    return rows


def mounted(row):
    points = row.get("mountpoints") or []
    children = row.get("children") or []
    if not isinstance(points, list) or not isinstance(children, list):
        raise ValueError("nas-prefire-unavailable")
    return any(points) or any(mounted(child) for child in children)


def contains_root(row):
    points = row.get("mountpoints") or []
    children = row.get("children") or []
    if not isinstance(points, list) or not isinstance(children, list):
        raise ValueError("nas-prefire-unavailable")
    return "/" in points or any(contains_root(child) for child in children)


def choose_disk(device):
    rows = disk_census()
    disks = [row for row in rows if row.get("type") == "disk"]
    if device is not None:
        # Reject a system disk even when explicitly selected.
        matches = [row for row in disks if os.path.realpath(row.get("path", "")) == os.path.realpath(device)]
        if any(contains_root(row) for row in matches):
            raise ValueError("agathodaimon-nas-device-mounted")
        return device
    candidates = [row["path"] for row in disks
                  if (row.get("rm") in (True, 1, "1") or row.get("tran") == "usb")
                  and not mounted(row)]
    if not candidates:
        raise ValueError("backup-pair-drive-absent")
    if len(candidates) != 1:
        raise ValueError("backup-pair-drive-choice-required")
    return candidates[0]


def stage_request(device, flash):
    payload = {"device": device, "role": "backup", "flash": flash}
    envelope = _envelope.Request(payload, False, payload, "")
    return _setup._request(envelope)


def stamp(device, flash, intent_id):
    request = stage_request(device, flash)
    results = {}
    for name, action in (("plan", _setup.plan), ("key-create", _setup.key_create),
                         ("format", _setup.format), ("seat", _setup.seat)):
        if name == "seat":
            request["createdPartitionIdentity"] = results["format"].get("createdPartitionIdentity")
        started = time.monotonic()
        result = action(request)
        deed.finish("nas-setup", "nas-backup", result, started, request=intent_id)
        results[name] = result
        if not result.get("ok"):
            if name != "plan":
                key = results.get("key-create", {})
                fmt = results.get("format", {})
                seat = results.get("seat", {})
                rescue = stage_request(device, flash)
                rescue.update(createdKeyIdentity=key.get("createdKeyIdentity"),
                              formatOk=fmt.get("ok"),
                              diskMutationAttempted=fmt.get("diskMutationAttempted"),
                              createdPartitionIdentity=fmt.get("createdPartitionIdentity"),
                              deviceIdentity=fmt.get("deviceIdentity"),
                              diskCleanVerified=fmt.get("diskCleanVerified"),
                              seatMutationAttempted=seat.get("mutationAttempted"),
                              seatRolledBack=seat.get("rolledBack"))
                started = time.monotonic()
                rescued = _setup.rollback(rescue)
                deed.finish("nas-setup", "nas-backup", rescued, started, request=intent_id)
            return refusal(result.get("firstMissingSignal"), name)
    return None


def admit(envelope):
    payload = envelope.payload
    mac = payload.get("homeserver_mac")
    size = payload.get("main_size_bytes")
    device = payload.get("device")
    flash = payload.get("flash", False)
    if (not isinstance(mac, str) or not MAC.fullmatch(mac) or type(size) is not int or size < 1
            or ("device" in payload and (not isinstance(device, str) or not DEVICE.fullmatch(device)
                or device in ("/dev/.", "/dev/.."))) or type(flash) is not bool):
        return refusal("backup-drive-ask-failed")
    try:
        host, port = pull.seat()
        pull.prove_home(host, port, mac)
    except Exception:
        return refusal("mirror-home-unproven")
    flashed = False
    try:
        device = choose_disk(device)
        observed = prefire.observe(device, "backup")
        if observed["sizeBytes"] * 10000 < size * 9667:
            return refusal("nas-backup-too-small")
        blank = observed["blank"]
        ours = not blank and bool(observed.get("partUuid"))
        if not blank and not ours and not flash:
            return refusal("nas-drive-not-blank")
        if not ours:
            failed = stamp(device, flash, envelope.intent_id)
            if failed is not None:
                return failed
            flashed = True
            observed = prefire.observe(device, "backup")
        if not observed.get("partUuid"):
            result = refusal("nas-prefire-unavailable")
            result["flashed"] = flashed
            return result
        # Re-prove the seat immediately before the existing ask selects its gateway.
        host, port = pull.seat()
        pull.prove_home(host, port, mac)
        result = drive_ask.ask(REQUEST_ROUTE, STATUS_ROUTE,
                               {"part_uuid": observed["partUuid"], "size_bytes": observed["sizeBytes"]})
        if not result.get("ok"):
            result["flashed"] = flashed
            return result
        if result.get("state") != "accepted":
            result = refusal("backup-pair-ask-not-standing")
            result["flashed"] = flashed
            return result
        result["flashed"] = flashed
        return result
    except prefire.ObservationError as error:
        result = refusal(error.signal)
    except pull.nas.Refusal:
        result = refusal("mirror-home-unproven")
    except ValueError as error:
        signal = str(error)
        if signal not in {"backup-pair-drive-absent", "backup-pair-drive-choice-required",
                          "nas-prefire-unavailable", "agathodaimon-nas-device-mounted"}:
            signal = "backup-drive-ask-failed"
        result = refusal(signal)
    except (OSError, KeyError, TypeError, subprocess.SubprocessError, _setup.Refusal):
        result = refusal("backup-drive-ask-failed")
    result["flashed"] = flashed
    return result


def main(argv=None):
    del argv
    started = time.monotonic()
    try:
        envelope = _envelope.read_fields("homeserver_mac", "main_size_bytes", "device", "flash")
        result = admit(envelope)
    except _envelope.EnvelopeError:
        result = refusal("backup-drive-ask-failed")
    try:
        with redirect_stderr(io.StringIO()):
            send("sbin", "backup-pair-admit", result["ok"], target="backup_pair",
                 duration_ms=int((time.monotonic() - started) * 1000), counts={},
                 outcome="ok" if result["ok"] else "failed",
                 signal="none" if result["ok"] else result["firstMissingSignal"])
    except Exception:
        pass
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
