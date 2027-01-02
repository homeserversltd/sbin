"""Link this box to its proved HomeServer for folder backup, without a drive."""
import hashlib
import http.client
from importlib import import_module
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time

from agathodaimon._deed import send
from agathodaimon._envelope import attach, read_fields, wipe_bytes
from agathodaimon._nidus.lock import held_dir
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon.lib.keyman_export.index import KeymanExportError, MISSING_KEY
from agathodaimon.storage.backup.drive.ask import index as _drive_ask
from agathodaimon._nidus.receipt_fields import nullable_signal

_push = import_module("agathodaimon.storage.backup.box-sync.push.index")
_home = _push._folders._home
_ROUTE = "/api/v1/storage/backup-box-pairing/link-one-lan-box-for-folder-backup"
_PIN_REQUIRED = "box-sync-link-pin-required"
_PIN_WRONG = "box-sync-link-pin-wrong"
_FAILED = "box-sync-link-failed"


def _refusal(signal):
    return {"ok": False, "linked": False, "first_missing_signal": nullable_signal(signal)}


def _inlet_pin(request):
    flags = request.value.get("flags")
    inlet = flags.get("inlet") if isinstance(flags, dict) else None
    return inlet.get("pin") if isinstance(inlet, dict) else None


def _hostname(root):
    try:
        name = (root / "etc/hostname").read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        name = ""
    return name or socket.gethostname()


def _credential_digest(root, mac, host, port):
    username = secret = None
    try:
        # Serialize the missing-key decision and seal across link presses.
        with held_dir("box-sync-link", path=root / "vault/.keys"):
            try:
                username, secret = _push._export_pair(root)
            except KeymanExportError as error:
                if error.signal != MISSING_KEY:
                    raise
                secret = bytearray(secrets.token_urlsafe(32), "ascii")
                context = None if root == Path("/") else (root, str(root / "vault/keyman/keyman"), host, port)
                _drive_ask.new_pair(mac, secret, context)
            else:
                if not _push._tunnel.valid_credential(username, secret) or username.decode("ascii").lower() != mac:
                    raise ValueError("backup pair does not belong to this box")
            return hashlib.sha256(secret).hexdigest()
    finally:
        for buffer in (username, secret):
            if buffer is not None:
                wipe_bytes(buffer)


def _post_link(host, port, mac, hostname, digest, pin):
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        body = bytearray(json.dumps({"mac": mac, "hostname": hostname, "credential_sha256": digest,
                                     "flags": {"exousia": {"pin": pin}}}, separators=(",", ":")), "ascii")
        try:
            conn.request("POST", _ROUTE, body=body, headers={"Content-Type": "application/json", "Connection": "close"})
        finally:
            wipe_bytes(body)
        with conn.getresponse() as reply:
            status = reply.status
            if status not in (200, 401, 403):
                return _refusal(_FAILED)
            raw = reply.read(65537)
            if len(raw) > 65536:
                return _refusal(_FAILED)
        answer = json.loads(raw)
    finally:
        conn.close()
    if isinstance(answer, dict):
        if status == 200 and answer.get("ok") is True:
            return {"ok": True, "linked": True, "state": "accepted",
                    "has_backup_drive": bool(answer.get("has_backup_drive", False)), "first_missing_signal": None}
        if status in (401, 403):
            remote_signal = answer.get("first_missing_signal") or answer.get("signal")
            if remote_signal == "exousia-pin-wrong":
                return _refusal(_PIN_WRONG)
            if remote_signal == "exousia-pin-required":
                return _refusal(_PIN_REQUIRED)
    return _refusal(_FAILED)


def _link(pin):
    if not isinstance(pin, str) or not pin:
        return _refusal(_PIN_REQUIRED)
    try:
        root = runtime_root()
        config = _push._read_object(appliance_runtime_path("config"))
        host, port = _push._prove_home(root, config)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            RecursionError, _home.FolderError, http.client.HTTPException):
        return _refusal("box-sync-home-unproven")
    try:
        mac = _drive_ask.own_mac(None)  # The normal runtime path follows the scratch root too.
        hostname = _hostname(root)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return _refusal(_FAILED)
    try:
        digest = _credential_digest(root, mac, host, port)
    except (OSError, ValueError, RuntimeError, KeymanExportError, subprocess.SubprocessError):
        return _refusal("box-sync-credential-unavailable")
    try:
        return _post_link(host, port, mac, hostname, digest, pin)
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        return _refusal(_FAILED)


def main(argv=None):
    started = time.monotonic()
    # Opt into the protected envelope echo even though the PIN is in flags.inlet,
    # not a payload field or the CLI's local exousia gate.
    try:
        request = read_fields(secret=("pin",), max_input_bytes=65536)
    except (ValueError, RecursionError):
        request = None
        result = _refusal(_FAILED)
    else:
        result = _link(_inlet_pin(request)) if request.envelope else _refusal(_FAILED)
    signal = result["first_missing_signal"]
    outcome = "ok" if result["ok"] else "failed" if signal == _FAILED else "refused"
    send("box-sync", "link", result["ok"], target="nas", outcome=outcome, signal=signal,
         duration_ms=int((time.monotonic() - started) * 1000))
    if request is not None:
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
