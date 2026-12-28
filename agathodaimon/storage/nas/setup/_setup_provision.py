"""NAS key custody, partition formatting, and filesystem provisioning."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from typing import Any

from agathodaimon.lib.keyman_export.index import export_credential, KEYMAN, KeymanExportError
from agathodaimon.lib.keyman_custody.custody import call as custody_call
from agathodaimon.storage.nas.runtime import _mapper_state, Refusal, runtime_path

from ._setup_preflight import (
    BLKID,
    _capture_early_partition_identity,
    GPT_LINUX_LUKS_TYPE,
    _probe_block_from_tree,
    _probe_partition_type,
    _probe_partlabel,
    SGDISK,
    UDEVADM,
)
from ._setup_support import _decode_output, _record, _run

WIPEFS = "/usr/sbin/wipefs"
CRYPTSETUP = "/usr/sbin/cryptsetup"
MKFS_XFS = "/usr/sbin/mkfs.xfs"

_KEYMAN_SIGNAL_MAP = {
    "non-root": "agathodaimon-nas-root-required",
    "uninitialized-system": "agathodaimon-nas-keyman-uninitialized-system",
    "missing-key": "agathodaimon-nas-keyman-missing-key",
    "malformed-key-file": "agathodaimon-nas-keyman-malformed-key-file",
    "preflight-unobservable": "agathodaimon-nas-keyman-preflight-unobservable",
    "keyman-export-lock-timeout": "agathodaimon-nas-key-export-lock-timeout",
    "service-name-invalid": "agathodaimon-nas-keyman-service-invalid",
    "exchange-artifact-preexisting": "agathodaimon-nas-keyman-exchange-preexisting",
    "exchange-artifact-malformed": "agathodaimon-nas-key-export-invalid",
    "exchange-artifact-raced": "agathodaimon-nas-keyman-exchange-raced",
    "exchange-cleanup-failed": "agathodaimon-nas-keyman-exchange-cleanup-failed",
    "exchange-mount-failed": "agathodaimon-nas-keyman-exchange-mount-failed",
    "exchange-obliteration-failed": "agathodaimon-nas-keyman-exchange-obliteration-failed",
    "export-failed": "agathodaimon-nas-key-export-failed",
    "export-timeout": "agathodaimon-nas-key-export-failed",
    "export-unavailable": "agathodaimon-nas-key-export-failed",
    "scratch-context-invalid": "agathodaimon-nas-key-export-failed",
}


def _export_named_key(receipt: dict[str, Any], service_name: str, step: str) -> bytearray:
    try:
        username, material = export_credential(service_name)
        _zero(username)
    except KeymanExportError as failure:
        signal_name = _KEYMAN_SIGNAL_MAP.get(failure.signal, "agathodaimon-nas-key-export-failed")
        readback: dict[str, Any] = {"observed": signal_name}
        if failure.return_code is not None:
            readback["rc"] = failure.return_code
        _record(receipt, step, False, **readback)
        raise Refusal(signal_name, step, failure.return_code) from None
    except Exception:
        _record(receipt, step, False, observed="export-unavailable")
        raise Refusal("agathodaimon-nas-key-export-failed", step) from None
    _record(receipt, step, True, present=True, bytes=len(material))
    return material


def _read_key_file(path: str) -> os.stat_result | None:
    path = str(runtime_path(path))
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise Refusal("agathodaimon-nas-key-unobservable", "key-preflight")
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise Refusal("agathodaimon-nas-key-conflict", "key-preflight")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        opened = os.fstat(fd)
        os.close(fd)
    except OSError:
        raise Refusal("agathodaimon-nas-key-unreadable", "key-preflight")
    if (st.st_dev, st.st_ino) != (opened.st_dev, opened.st_ino) or not stat.S_ISREG(opened.st_mode):
        raise Refusal("agathodaimon-nas-key-raced", "key-preflight")
    return st


def _key_path(service_role: str) -> str:
    return f"/vault/.keys/{service_role}.key"


def _keyman_receipt(result: subprocess.CompletedProcess[bytes], operation: str, service: str) -> bool:
    try:
        value = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        return False
    if not isinstance(value, dict):
        return False
    payload = value.get("payload")
    return (value.get("schema") == "keyman.receipt.v1" and value.get("ok") is True
            and value.get("command") == operation and value.get("secret_free") is True
            and isinstance(payload, dict) and payload.get("service") == service
            and (operation != "delete" or payload.get("deleted") is True))


def _create_key(receipt: dict[str, Any], service_role: str, info: dict[str, Any]) -> tuple[bytearray, dict[str, Any] | None]:
    path = _key_path(service_role)
    created_identity = None
    if not os.access(runtime_path(KEYMAN), os.X_OK):
        raise Refusal("agathodaimon-nas-keyman-unavailable", "key-create")
    try:
        existing = _read_key_file(path)
        _record(receipt, "key-preflight", True, present=existing is not None, regular=existing is not None)
        if existing is not None and info.get("createdKeyIdentity") is not None:
            # A fresh transaction may reuse a pre-existing NAS key, but this
            # transaction must not silently repeat its own exclusive create.
            _record(receipt, "key-create", False, rc=2, created=False, regular=True)
            raise Refusal("agathodaimon-nas-key-already-exists", "key-create", 2)
        if existing is None:
            if service_role != "nas":
                raise Refusal("agathodaimon-nas-key-record-changed", "key-preflight")
            password = bytearray()
            input_data = bytearray()
            try:
                try:
                    with open(runtime_path("/root/key/skeleton.key"), "rb") as source:
                        password.extend(source.read(513))
                except OSError:
                    raise Refusal("agathodaimon-nas-key-create-failed", "key-create") from None
                if password.endswith(b"\n"):
                    del password[-1:]
                if not password or len(password) > 511 or any(c in password for c in b'\0\r\n"'):
                    raise Refusal("agathodaimon-nas-key-create-failed", "key-create")
                try:
                    password.decode("utf-8")
                except UnicodeDecodeError:
                    raise Refusal("agathodaimon-nas-key-create-failed", "key-create") from None
                input_data.extend(b'username="nas"\npassword="')
                input_data.extend(password)
                input_data.extend(b'"\n')
                # Without --replace, native newkey uses exclusive creation.
                result = custody_call("newkey", _run, [KEYMAN, "newkey", "--stdin", service_role],
                                      input_data=input_data, step="key-create", deed_target=service_role)
            finally:
                _zero(password)
                _zero(input_data)
            created = _read_key_file(path)
            accepted = result.returncode == 0 and _keyman_receipt(result, "newkey", service_role)
            if accepted and created is not None:
                created_identity = {"dev": created.st_dev, "ino": created.st_ino, "uid": created.st_uid,
                                    "mode": stat.S_IMODE(created.st_mode)}
                info["createdKeyIdentity"] = created_identity
            _record(receipt, "key-create", accepted and created is not None,
                    rc=result.returncode, created=created is not None, regular=created is not None)
            if result.returncode == 2 and result.stderr.rstrip(b"\n") == b"ERROR: key file already exists":
                raise Refusal("agathodaimon-nas-key-already-exists", "key-create", result.returncode)
            if not accepted or created is None:
                raise Refusal("agathodaimon-nas-key-create-failed", "key-create", result.returncode)
    except KeymanExportError as failure:
        signal_name = _KEYMAN_SIGNAL_MAP.get(failure.signal, "agathodaimon-nas-key-create-failed")
        raise Refusal(signal_name, "key-create", failure.return_code) from None
    return _export_named_key(receipt, service_role, "key-export"), created_identity


def _zero(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _luks_is_luks(partition: str) -> tuple[bool, str | None]:
    result = _run([CRYPTSETUP, "isLuks", "--type", "luks2", "--", partition], step="luks-readback")
    if result.returncode == 0:
        return True, "luks2"
    if result.returncode == 1:
        return False, None
    raise Refusal("agathodaimon-nas-luks-readback-failed", "luks-readback", result.returncode)


def _verify_luks2(receipt: dict[str, Any], partition: str) -> None:
    is_luks, _ = _luks_is_luks(partition)
    if not is_luks:
        _record(receipt, "luks-readback", False, isLuks=False, type=None)
        raise Refusal("agathodaimon-nas-luks-readback-missing", "luks-readback")
    dump = _run([CRYPTSETUP, "luksDump", "--", partition], step="luks-readback")
    if dump.returncode != 0:
        _record(receipt, "luks-readback", False, isLuks=True, rc=dump.returncode)
        raise Refusal("agathodaimon-nas-luks-readback-failed", "luks-readback", dump.returncode)
    try:
        version_two = re.search(rb"(?m)^Version:\s*2\s*$", dump.stdout) is not None
    except TypeError:
        version_two = False
    _record(receipt, "luks-readback", version_two, isLuks=True, type="luks2" if version_two else "unknown")
    if not version_two:
        raise Refusal("agathodaimon-nas-luks-version-mismatch", "luks-readback")


def _filesystem_type(device: str) -> str | None:
    result = _run([BLKID, "-s", "TYPE", "-o", "value", "--", device], step="xfs-readback")
    if result.returncode != 0:
        return None
    value = _decode_output(result, "xfs-readback")
    return value if value in {"xfs", "crypto_LUKS"} else None


def _cleanup_key(receipt: dict[str, Any], service_role: str, identity: dict[str, Any] | None,
                 cleanup_certain: bool, rollback: list[dict[str, Any]]) -> None:
    if identity is None:
        return
    path = runtime_path(_key_path(service_role))
    same = False
    result = None
    result_rc = None
    failure_reason = None
    try:
        if not os.access(runtime_path(KEYMAN), os.X_OK):
            raise Refusal("agathodaimon-nas-keyman-unavailable", "delete-created-key")
        try:
            st = os.lstat(path)
            same = (stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_dev == identity["dev"]
                    and st.st_ino == identity["ino"] and st.st_uid == identity["uid"]
                    and stat.S_IMODE(st.st_mode) == identity["mode"])
        except OSError:
            same = False
        if not cleanup_certain or not same:
            rollback.append({"step": "retain-created-key", "ok": False,
                             "readback": {"present": same, "cleanupCertain": cleanup_certain,
                                          "rc": None,
                                          "reason": "rollback-incomplete" if not cleanup_certain else "key-identity-mismatch"}})
            return
        result = custody_call("delete", _run, [KEYMAN, "delete", service_role], step="delete-created-key", deed_target=service_role)
        result_rc = result.returncode
        if result_rc == 0 and not _keyman_receipt(result, "delete", service_role):
            failure_reason = "agathodaimon-nas-keyman-receipt-invalid"
    except Refusal as failure:
        result_rc = failure.return_code
        failure_reason = failure.signal_name
    except KeymanExportError as failure:
        result_rc = failure.return_code
        failure_reason = _KEYMAN_SIGNAL_MAP.get(failure.signal, "agathodaimon-nas-key-delete-failed")
    try:
        os.lstat(path)
        absent = False
    except FileNotFoundError:
        absent = True
    except OSError:
        absent = False
    okay = result is not None and result.returncode == 0 and absent and failure_reason is None
    reason = "deleted-and-absent" if okay else (failure_reason or
             ("delete-command-failed" if result is not None and result.returncode != 0 else "key-still-present-or-unreadable"))
    rollback.append({"step": "delete-created-key", "ok": okay,
                     "readback": {"rc": result_rc, "absent": absent, "identityMatched": same,
                                  "reason": reason}})


def _format_span(receipt: dict[str, Any], info: dict[str, Any], material: bytearray,
                 mutations: dict[str, Any], partition: str, device: str, mapper: str) -> None:
    # Record possible partial effects before each command that can mutate disk state.
    mutations["diskMutationAttempted"] = True
    sgdisk = [SGDISK, "--zap-all", "--new=1:0:0", f"--typecode=1:{GPT_LINUX_LUKS_TYPE}", "--", device]
    try:
        result = _run(sgdisk, step="gpt-partition")
    except Refusal as failure:
        if failure.signal_name == "agathodaimon-nas-command-group-unreaped":
            _record(receipt, "early-partition-identity", False, observed=False,
                    reason="gpt-child-group-unreaped")
        else:
            # A completed failing command may still have left a partial GPT write.
            _capture_early_partition_identity(receipt, info)
        raise
    # sgdisk can leave a partition behind even when it returns a failure status.
    _capture_early_partition_identity(receipt, info)
    if result.returncode != 0:
        raise Refusal("agathodaimon-nas-command-failed", "gpt-partition", result.returncode)
    if not _probe_partition_type(receipt, device):
        raise Refusal("agathodaimon-nas-partition-type-mismatch", "partition-type-readback")

    trigger = _run([UDEVADM, "trigger", "--subsystem-match=block", "--action=change"], step="udev-trigger")
    trigger_ok = trigger.returncode == 0
    _record(receipt, "udev-trigger", trigger_ok, rc=trigger.returncode)
    if not trigger_ok:
        raise Refusal("agathodaimon-nas-udev-trigger-failed", "udev-trigger", trigger.returncode)
    settle = _run([UDEVADM, "settle", "--timeout=30"], step="udev-settle")
    settle_ok = settle.returncode == 0
    _record(receipt, "udev-settle", settle_ok, rc=settle.returncode)
    if not settle_ok:
        raise Refusal("agathodaimon-nas-udev-settle-failed", "udev-settle", settle.returncode)
    partition_node = _probe_block_from_tree(receipt, partition, "part")
    if partition_node is None:
        raise Refusal("agathodaimon-nas-partition-readback-missing", "partition-readback")
    info["createdPartitionIdentity"] = partition_node["maj:min"]
    _record(receipt, "gpt-partition", True, rc=result.returncode, partitionExists=True,
            partitionType=partition_node.get("type"), identity=partition_node.get("maj:min"),
            typecode=GPT_LINUX_LUKS_TYPE)

    mutations["diskMutationAttempted"] = True
    format_command = [CRYPTSETUP, "luksFormat", "--type", "luks2", "--batch-mode", "--key-file", "-", "--", partition]
    formatted = _run(format_command, input_data=bytes(material), timeout=180, step="luks-format")
    _zero(material)
    try:
        _verify_luks2(receipt, partition)
    except Refusal as readback_failure:
        if formatted.returncode != 0:
            raise Refusal("agathodaimon-nas-command-failed", "luks-format", formatted.returncode)
        raise readback_failure
    if formatted.returncode != 0:
        raise Refusal("agathodaimon-nas-command-failed", "luks-format", formatted.returncode)
    _record(receipt, "luks-format", True, rc=formatted.returncode, luks2=True)

    mutations["mapperOpenAttempted"] = True
    open_material = _export_again(receipt, info["serviceRole"])
    try:
        opened = _run([CRYPTSETUP, "open", "--batch-mode", "--key-file", "-", "--", partition, mapper],
                      input_data=bytes(open_material), timeout=120, step="cryptsetup-open")
    finally:
        _zero(open_material)
    mapper_state = _mapper_state(receipt, info)
    _record(receipt, "cryptsetup-open", bool(opened.returncode == 0 and mapper_state.get("exists") and mapper_state.get("backingMatches")),
            rc=opened.returncode, mapper=mapper, **mapper_state)
    if opened.returncode != 0 or not mapper_state.get("exists") or not mapper_state.get("backingMatches"):
        raise Refusal("agathodaimon-nas-mapper-open-failed", "cryptsetup-open", opened.returncode)

    mkfs = _run([MKFS_XFS, "-f", f"/dev/mapper/{mapper}"], timeout=180, step="mkfs-xfs")
    xfs_type = _filesystem_type(f"/dev/mapper/{mapper}")
    _record(receipt, "mkfs-xfs", mkfs.returncode == 0 and xfs_type == "xfs", rc=mkfs.returncode, filesystem=xfs_type)
    if mkfs.returncode != 0 or xfs_type != "xfs":
        raise Refusal("agathodaimon-nas-xfs-format-failed", "mkfs-xfs", mkfs.returncode)

    close = _run([CRYPTSETUP, "close", mapper], step="cryptsetup-close-format-mapper")
    closed = not _mapper_state(receipt, info).get("exists")
    _record(receipt, "cryptsetup-close-format-mapper", close.returncode == 0 and closed, rc=close.returncode, absent=closed)
    if close.returncode != 0 or not closed:
        raise Refusal("agathodaimon-nas-mapper-close-failed", "cryptsetup-close-format-mapper", close.returncode)
    mutations["mapperOpenAttempted"] = False

    label = info["partlabel"]
    label_command = _run([SGDISK, f"--change-name=1:{label}", "--", device], step="partlabel-assign")
    trigger = _run([UDEVADM, "trigger", "--subsystem-match=block", "--action=change"], step="partlabel-trigger")
    settle = _run([UDEVADM, "settle", "--timeout=30"], step="partlabel-settle")
    label_readback = _probe_partlabel(receipt, partition, label)
    okay = label_command.returncode == 0 and trigger.returncode == 0 and settle.returncode == 0 and label_readback
    _record(receipt, "partlabel-assign", okay, rc=label_command.returncode, udevTriggerRc=trigger.returncode,
            udevSettleRc=settle.returncode, partlabel=label if label_readback else None)
    if not okay:
        bad = next((r for r in (label_command, trigger, settle) if r.returncode != 0), label_command)
        raise Refusal("agathodaimon-nas-partlabel-failed", "partlabel-assign", bad.returncode)


def _export_again(receipt: dict[str, Any], service_role: str) -> bytearray:
    return _export_named_key(receipt, service_role, "key-export-for-open")
