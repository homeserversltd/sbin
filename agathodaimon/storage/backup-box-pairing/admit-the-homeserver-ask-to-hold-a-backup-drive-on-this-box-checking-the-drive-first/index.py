"""Admit a HomeServer ask after checking and, if needed, seating a drive."""
import io
import json
import os
import re
import stat
import subprocess
import time
import urllib.request
from contextlib import redirect_stderr

from agathodaimon import _envelope
from agathodaimon._load_trace import _caduceus_base_url
from agathodaimon._deed import send
from agathodaimon.lib.keyman_export.index import MISSING_KEY, KeymanExportError, export_credential
from agathodaimon.storage.backup.drive.ask import index as drive_ask
from agathodaimon.storage.backup.mirror.pull import index as pull
from agathodaimon.storage.nas import deed, runtime
from agathodaimon.storage.nas.setup import _setup
from agathodaimon.storage.nas.setup.prefire import index as prefire
from agathodaimon._nidus.receipt_fields import nullable_signal

REQUEST_ROUTE = "/api/v1/storage/backup-box-pairing/add-a-pending-member-for-a-lan-box-that-requests-pairing"
STATUS_ROUTE = "/api/v1/storage/backup-box-pairing/status-one-pair-member-named-by-mac-and-credential-in-the-payload"
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
DEVICE = re.compile(r"/dev/[A-Za-z0-9._-]{1,128}\Z")


def refusal(signal, stage=None):
    result = {"ok": False, "first_missing_signal": nullable_signal(signal), "flashed": False}
    if stage is not None:
        result["failed_stage"] = stage
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def standing_ask(mac, size):
    own = drive_ask.own_mac(None)
    path = ("/api/v1/appliance/household-notification-ledger/"
            "list-the-pending-household-notifications-by-reading-the-ledger-or-asking-the-gateway")
    request = urllib.request.Request(_caduceus_base_url() + path, data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=4) as response:
        if response.status != 200:
            raise ValueError("backup-drive-ask-failed")
        raw = response.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError("backup-drive-ask-failed")
    receipt = json.loads(raw)
    stop = receipt.get("stop") if isinstance(receipt, dict) else None
    noun, verb = path.removeprefix("/api/v1/").rsplit("/", 1)
    if (not isinstance(receipt, dict) or receipt.get("ok") is not True
            or receipt.get("gateway") == "unreachable"
            or receipt.get("schema") != "caduceus.staff.receipt.v1"
            or not isinstance(stop, dict) or stop.get("noun") != noun or stop.get("verb") != verb
            or not isinstance(receipt.get("notifications"), list)):
        raise ValueError("backup-drive-ask-failed")
    rows = [row for row in receipt["notifications"] if isinstance(row, dict)
            and row.get("id") == "backup-pair-ask:" + own]
    if len(rows) != 1:
        return False
    row = rows[0]
    act = row.get("act")
    if row.get("state") != "pending" or not isinstance(act, dict):
        return False
    fields = act.get("fields")
    target = act.get("target")
    return (act.get("verb") == "pair-yes" and isinstance(target, dict) and target.get("mac") == own
            and isinstance(fields, dict) and fields.get("homeserver_mac") == mac
            and type(fields.get("main_size_bytes")) is int and fields["main_size_bytes"] == size)


def drive_identity(device):
    result = subprocess.run(["/usr/bin/lsblk", "--json", "--bytes", "--paths", "--output",
                             "PATH,SIZE,SERIAL,WWN,PTUUID", "--", device],
                            capture_output=True, timeout=15, check=False)
    if result.returncode:
        raise ValueError("nas-prefire-unavailable")
    nodes = json.loads(result.stdout).get("blockdevices")
    if not isinstance(nodes, list):
        raise ValueError("nas-prefire-unavailable")
    matches = [row for row in nodes if isinstance(row, dict) and isinstance(row.get("path"), str)
               and os.path.realpath(row["path"]) == os.path.realpath(device)]
    if len(matches) != 1 or type(matches[0].get("size")) is not int:
        raise ValueError("nas-prefire-unavailable")
    row = matches[0]
    if any(key not in row or (row[key] is not None and not isinstance(row[key], str))
           for key in ("serial", "wwn", "ptuuid")):
        raise ValueError("nas-prefire-unavailable")
    return tuple(row[key] for key in ("path", "size", "serial", "wwn", "ptuuid"))


def disk_census():
    result = subprocess.run(["/usr/bin/lsblk", "--json", "--bytes", "--paths", "--tree", "--output",
                             "PATH,TYPE,RM,TRAN,MOUNTPOINTS,MODEL,SIZE,FSTYPE,PTTYPE,PARTLABEL,PARTUUID,MAJ:MIN"], capture_output=True,
                            timeout=15, check=False)
    if result.returncode:
        raise ValueError("nas-prefire-unavailable")
    tree = json.loads(result.stdout)
    rows = tree["blockdevices"]
    if not isinstance(rows, list):
        raise ValueError("nas-prefire-unavailable")
    return rows


def mounted(row, *, except_at=None):
    points = row.get("mountpoints") or []
    children = row.get("children") or []
    if not isinstance(points, list) or not isinstance(children, list):
        raise ValueError("nas-prefire-unavailable")
    return (any(point and point != except_at for point in points)
            or any(mounted(child, except_at=except_at) for child in children))


def contains_root(row):
    points = row.get("mountpoints") or []
    children = row.get("children") or []
    if not isinstance(points, list) or not isinstance(children, list):
        raise ValueError("nas-prefire-unavailable")
    return "/" in points or any(contains_root(child) for child in children)


def descendants(row):
    yield row
    children = row.get("children") or []
    if not isinstance(children, list):
        raise ValueError("nas-prefire-unavailable")
    for child in children:
        if not isinstance(child, dict):
            raise ValueError("nas-prefire-unavailable")
        yield from descendants(child)


def candidate_row(row):
    path, size = row.get("path"), row.get("size")
    if (not isinstance(path, str) or not DEVICE.fullmatch(path)
            or path in ("/dev/.", "/dev/..") or type(size) is not int or size < 1):
        raise ValueError("nas-prefire-unavailable")
    nodes = list(descendants(row))
    model = row.get("model")
    if not isinstance(model, str) or not re.fullmatch(r"[\x20-\x2e\x30-\x7e]{0,64}", model):
        model = None
    transport = row.get("tran")
    if transport not in ("usb", "sata", "ata", "nvme", "sas", "scsi", "mmc", "virtio", "iscsi", "fc", "spi", "ieee1394"):
        transport = None
    return {"device": path, "model": model, "sizeBytes": size, "transport": transport,
            "blank": (len(nodes) == 1 and not row.get("pttype") and not row.get("fstype")
                      and not prefire._signatures(path)),
            "hasRoleLabel": any(node.get("type") == "part" and node.get("partlabel") == "homeserver-backup-nas" for node in nodes)}


class DriveChoiceRequired(ValueError):
    def __init__(self, candidates):
        super().__init__("backup-pair-drive-choice-required")
        self.candidates = candidates


def is_ours(device, observed):
    if observed.get("blank") is not False or not observed.get("partUuid"):
        return False
    try:
        matches = [row for row in disk_census() if row.get("type") == "disk"
                   and os.path.realpath(row.get("path", "")) == os.path.realpath(device)]
        if len(matches) != 1:
            return False
        parts = [node for node in descendants(matches[0]) if node.get("type") == "part"
                 and node.get("partlabel") == "homeserver-backup-nas"
                 and node.get("partuuid") == observed["partUuid"]]
        if len(parts) != 1:
            return False
        devices = {node.get("maj:min") for node in descendants(parts[0]) if node.get("maj:min")}
        with open("/proc/self/mountinfo", encoding="utf-8") as stream:
            for line in stream:
                fields = line.split()
                if len(fields) >= 6 and fields[4] == "/mnt/nas_backup" and fields[2] in devices:
                    return True
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return False
    partition = parts[0].get("path")
    if not isinstance(partition, str) or not DEVICE.fullmatch(partition) or partition in ("/dev/.", "/dev/.."):
        return False
    for name in dict.fromkeys((runtime._role_info("backup")["key"], "nas")):
        username = material = None
        try:
            # The exporter owns and destroys its per-call exchange before returning.
            try:
                username, material = export_credential(name)
            except KeymanExportError as error:
                if error.signal == MISSING_KEY:
                    continue
                return False
            result = runtime._run([runtime.CRYPTSETUP, "open", "--test-passphrase",
                                   "--key-file", "-", "--", partition],
                                  input_data=material, timeout=120,
                                  step="backup-key-probe", suppress_output=True)
            if result.returncode == 0:
                return True
            if result.returncode != 2:
                return False
        except (runtime.Refusal, OSError, subprocess.SubprocessError):
            return False
        finally:
            if username is not None:
                _setup._zero(username)
            if material is not None:
                _setup._zero(material)
    return False


def choose_disk(device):
    rows = disk_census()
    disks = [row for row in rows if row.get("type") == "disk"]
    if device is not None:
        # Reject a system disk even when explicitly selected.
        matches = [row for row in disks if os.path.realpath(row.get("path", "")) == os.path.realpath(device)]
        if any(contains_root(row) for row in matches):
            raise ValueError("agathodaimon-nas-device-mounted")
        return device
    candidates = [row for row in disks
                  if (row.get("rm") in (True, 1, "1") or row.get("tran") == "usb")
                  and not contains_root(row)
                  and not mounted(row, except_at="/mnt/nas_backup")]
    if not candidates:
        raise ValueError("backup-pair-drive-absent")
    if len(candidates) > 1:
        raise DriveChoiceRequired([candidate_row(row) for row in candidates])
    return candidates[0]["path"]


def stage_request(device, flash):
    payload = {"device": device, "role": "backup", "flash": flash}
    envelope = _envelope.Request(payload, False, payload, "")
    return _setup._request(envelope)


def _ensure_backup_mountpoint():
    try:
        mountpoint = runtime.runtime_path("/mnt/nas_backup")
        parent_mode = os.lstat(mountpoint.parent).st_mode
        if not stat.S_ISDIR(parent_mode) or stat.S_ISLNK(parent_mode):
            return
        try:
            os.lstat(mountpoint)
        except FileNotFoundError:
            os.mkdir(mountpoint, 0o755)
    except (OSError, runtime.Refusal):
        # The setup plan owns the refusal and validation of existing paths.
        pass


def _close_unmounted_backup_mapper(device):
    mapper = runtime.ROLE["backup"]["mapper"]
    mapper_path = f"/dev/mapper/{mapper}"
    matches = [row for row in disk_census() if row.get("type") == "disk"
               and os.path.realpath(row.get("path", "")) == os.path.realpath(device)]
    if len(matches) != 1 or mounted(matches[0]):
        return None
    has_mapper = any(node.get("type") == "crypt" and node.get("path") == mapper_path
                     for node in descendants(matches[0]))
    if not has_mapper:
        return None
    result = runtime._run([runtime.CRYPTSETUP, "close", mapper], timeout=60,
                          step="close-stale-backup-mapper", suppress_output=True)
    if result.returncode != 0:
        return refusal("agathodaimon-nas-mapper-conflict", "mapper-preflight")
    return None


def stamp(device, flash, intent_id, observed, identity):
    if flash is not True:
        return refusal("backup-drive-ask-failed")
    closed = _close_unmounted_backup_mapper(device)
    if closed is not None:
        return closed
    request = stage_request(device, flash)
    results = {}
    _ensure_backup_mountpoint()
    for name, action in (("plan", _setup.plan), ("key-create", _setup.key_create),
                         ("format", _setup.format), ("seat", _setup.seat)):
        if name == "key-create":
            current = prefire.observe(device, "backup")
            current_identity = drive_identity(device)
            if (current.get("sizeBytes") != observed.get("sizeBytes")
                    or current.get("blank") is not observed.get("blank")
                    or current_identity != identity):
                return refusal("agathodaimon-nas-device-changed-before-erasure")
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
            return refusal(nullable_signal(result.get("first_missing_signal")), name)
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
    try:
        if not standing_ask(mac, size):
            return refusal("backup-pair-ask-not-standing")
    except Exception:
        return refusal("backup-drive-ask-failed")
    flashed = False
    try:
        device = choose_disk(device)
        observed = prefire.observe(device, "backup")
        identity = drive_identity(device)
        if identity[1] != observed["sizeBytes"]:
            return refusal("agathodaimon-nas-device-changed-before-erasure")
        if observed["sizeBytes"] * 10000 < size * 9667:
            return refusal("nas-backup-too-small")
        blank = observed["blank"]
        ours = is_ours(device, observed)
        if not ours and not flash:
            return refusal("backup-pair-drive-needs-format" if blank else "nas-drive-not-blank")
        if not ours:
            failed = stamp(device, flash, envelope.intent_id, observed, identity)
            if failed is not None:
                return failed
            flashed = True
            observed = prefire.observe(device, "backup")
        if not observed.get("partUuid"):
            result = refusal("nas-prefire-unavailable")
            result["flashed"] = flashed
            return result
        result = drive_ask.ask(REQUEST_ROUTE, STATUS_ROUTE,
                               {"part_uuid": observed["partUuid"], "size_bytes": observed["sizeBytes"]},
                               proven_home=(host, port))
        result.pop("candidates", None)
        if result.get("ok") is not True:
            result["flashed"] = flashed
            return result
        if result.get("state") != "accepted":
            result = refusal("backup-pair-ask-not-standing")
            result["flashed"] = flashed
            return result
        if ours:
            # Reused drives skip the stamp's seat step. Attach also verifies an existing mount.
            started = time.monotonic()
            try:
                attach = runtime.attach_role("backup", start_services=False)
            except runtime.Refusal as failure:
                attach = failure.receipt or {
                    "ok": False, "first_missing_signal": nullable_signal(failure.signal_name), "failedStep": failure.step,
                }
            if (attach.get("ok") is not True or attach.get("alreadyMounted") is not True
                    or (attach.get("shareStep") or {}).get("written") is True):
                deed.finish("nas-attach", "nas-backup", attach, started, request=envelope.intent_id)
            if attach.get("ok") is not True:
                result = refusal(nullable_signal(attach.get("first_missing_signal")) or "nas-attach-failed", "attach")
        if result["ok"] is True:
            try:
                source, _ = pull.nas.mount_info(pull.nas.DESTINATION, pull.nas.command)
                facts = pull.nas.device_facts(source, pull.nas.command)
                if pull.nas.partlabel(facts, pull.nas.command) != "homeserver-backup-nas":
                    raise pull.nas.Refusal("backup-partlabel-invalid")
            except pull.nas.Refusal as error:
                result = refusal(nullable_signal(str(error)), "mount-verify")
        result["flashed"] = flashed
        return result
    except DriveChoiceRequired as error:
        result = refusal("backup-pair-drive-choice-required")
        result["candidates"] = error.candidates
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
                 signal="none" if result["ok"] else result["first_missing_signal"])
    except Exception:
        pass
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
