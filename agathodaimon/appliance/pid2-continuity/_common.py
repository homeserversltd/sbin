"""Compare a root-seated routine with PID 2's own registration readback."""
import grp
import http.client
import json
import os
import stat
from contextlib import ExitStack

from agathodaimon import _envelope
from agathodaimon._caduceus_socket import request_local_caduceus
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.receipt_fields import nullable_signal

_NAMES = frozenset({"routine-nas", "routine-nas-backup", "routine-vault-portals",
                    "routine-calibre-upload", "routine-vpn"})
_SCHEMA = "caduceus.pid2.routine.v1"
_STATUS = "status-one-routine-by-its-routine-id"
_ENABLE = "enable-one-routine-registration-from-its-envelope"
_NOUN = "appliance/caduceus-pid2-routines"
_LIMIT = 1024 * 1024
_ENVELOPE_SIGNALS = {"invalid JSON", "JSON object required", "foreign envelope schema",
                     "missing envelope kernel keys: timestamp"}


class ContinuityFailure(RuntimeError):
    pass


def _root_custody(info):
    return (info.st_uid, info.st_gid) == (0, 0) and (info.st_mode & 0o022) == 0


def _appliance_dir_custody(info):
    # Only the appliance directory may carry the Caduceus group's birth custody.
    if info.st_gid == 0:
        return _root_custody(info)
    if info.st_uid != 0 or info.st_mode & 0o002:
        return False
    try:
        return info.st_gid == grp.getgrnam("caduceus").gr_gid
    except KeyError:
        return False


def _routines_dir_custody(info):
    # The inherited Caduceus group must not gain write access here.
    if info.st_uid != 0 or info.st_mode & 0o022:
        return False
    if info.st_gid == 0:
        return True
    try:
        return info.st_gid == grp.getgrnam("caduceus").gr_gid
    except KeyError:
        return False


def _read_routine(name):
    if not isinstance(name, str) or name not in _NAMES:
        raise ContinuityFailure("pid2-routine-custody-invalid")
    with ExitStack() as opened:
        try:
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            parent = os.open(runtime_root(), directory_flags)
            opened.callback(os.close, parent)
            # Walk from the trusted runtime root and keep each parent pinned.
            for part, custody in (("etc", _root_custody),
                                  ("appliance", _appliance_dir_custody),
                                  ("routines", _routines_dir_custody)):
                parent = os.open(part, directory_flags, dir_fd=parent)
                opened.callback(os.close, parent)
                if not custody(os.fstat(parent)):
                    raise ContinuityFailure("pid2-routine-custody-invalid")
            basename = name + ".json"
            named = os.stat(basename, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(named.st_mode) or not _root_custody(named):
                raise ContinuityFailure("pid2-routine-custody-invalid")
            fd = os.open(basename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            opened.callback(os.close, fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or not _root_custody(info)
                    or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
                raise ContinuityFailure("pid2-routine-custody-invalid")
        except (OSError, ValueError) as exc:
            raise ContinuityFailure("pid2-routine-custody-invalid") from exc
        try:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(_LIMIT + 1)
        except OSError as exc:
            raise ContinuityFailure("pid2-routine-file-unreadable") from exc
    if len(data) > _LIMIT:
        raise ContinuityFailure("pid2-routine-file-unreadable")
    return _without_test_tab(json.loads(data))


def _without_test_tab(value):
    if isinstance(value, dict):
        return {key: _without_test_tab(item) for key, item in value.items()
                if key != "test_tab_stage"}
    if isinstance(value, list):
        return [_without_test_tab(item) for item in value]
    return value


def _allows(seat, kind):
    types = seat.get("type")
    return "type" not in seat or types == kind or (isinstance(types, list) and kind in types)


def _project(value, seat):
    # Mirrors src/pid2/declared.rs; the installed public seat owns the fields.
    fields = seat.get("fields", seat.get("properties"))
    if isinstance(value, dict):
        if fields is not None:
            return {key: _project(item, fields[key]) for key, item in value.items() if key in fields}
        return value if _allows(seat, "object") else {}
    if isinstance(value, list):
        if "items" in seat:
            return [_project(item, seat["items"]) for item in value]
        return value if fields is None and _allows(seat, "array") else []
    return value


def _declaration(name):
    try:
        envelope = _read_routine(name)
        seat = json.loads((appliance_runtime_path("seats") / (_SCHEMA + ".json")).read_bytes())
        if seat["schema"] != _SCHEMA or envelope["schema"] != _SCHEMA:
            raise ValueError("foreign routine schema")
        if any(not isinstance(envelope[key], str) for key in seat["required"]):
            raise ValueError("invalid routine kernel")
        routine = envelope["routine"]
        routine_id, stages = routine["routine_id"], routine["stages"]
        if not isinstance(routine_id, str) or not routine_id or not isinstance(stages, list):
            raise ValueError("invalid routine")
        if any(not isinstance(stage, dict) for stage in stages):
            raise ValueError("invalid stage")
        projected = _project(envelope, seat)["routine"]["stages"]
        return envelope, routine_id, _canonical_json(projected)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise ContinuityFailure("pid2-routine-invalid") from exc


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _post(verb, payload, signal):
    try:
        status, _, body = request_local_caduceus(
            f"/api/v1/{_NOUN}/{verb}", method="POST", body=_canonical_json(payload).encode(),
            headers={"Content-Type": "application/json"}, timeout=45, max_bytes=_LIMIT + 1,
        )
        if not 200 <= status < 300 or len(body) > _LIMIT:
            raise ValueError("PID 2 request failed")
        receipt = json.loads(body)
        if (receipt["ok"] is not True or receipt.get("converged") is False
                or receipt["schema"] != "caduceus.staff.receipt.v1"
                or receipt["stop"] != {"noun": _NOUN, "verb": verb}):
            raise ValueError("unbound or unsuccessful PID 2 receipt")
        return receipt
    except (http.client.HTTPException, OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise ContinuityFailure(signal) from exc


def _is_current(status, routine_id, stages):
    row = status["registration"]
    if row is None:
        return False
    if row["routine_id"] != routine_id or type(row["enabled"]) is not bool:
        raise ValueError("invalid registration")
    envelope = row["envelope"]
    routine = envelope["routine"]
    stored_stages = routine["stages"]
    if (envelope["schema"] != _SCHEMA or routine["routine_id"] != routine_id
            or not isinstance(stored_stages, list)):
        raise ValueError("invalid stored routine")
    # Native status has already projected stored stages; do not ignore extra
    # fields in the actual answer or collapse JSON booleans into integers.
    return row["enabled"] and _canonical_json(stored_stages) == stages


def _compare(status, routine_id, stages, signal):
    try:
        return _is_current(status, routine_id, stages)
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise ContinuityFailure(signal) from exc


def _act(name, converge, answer):
    envelope, routine_id, stages = _declaration(name)
    answer["routine_id"] = routine_id
    if not converge:
        status = _post(_STATUS, {"id": routine_id}, "pid2-status-failed")
        current = _compare(status, routine_id, stages, "pid2-status-failed")
        answer["observed"] = {"routine_id": routine_id, "current": current}
        return "none" if current else "pid2-routine-drifted"

    answer["attempt"].update(attempted=True, step=_ENABLE)
    enabled = _post(_ENABLE, envelope, "pid2-enable-failed")
    if enabled.get("routine_id") != routine_id or type(enabled.get("changed")) is not bool:
        return "pid2-enable-failed"
    answer.update(changed=enabled["changed"], mutation_performed=enabled["changed"])
    # Enable returns the native status it already read. Never POST status here.
    readback = enabled.get("readback")
    if not isinstance(readback, dict):
        return "pid2-readback-mismatch"
    answer["readback"] = readback
    current = _compare(readback, routine_id, stages, "pid2-readback-mismatch")
    answer["observed"] = {"routine_id": routine_id, "current": current}
    return "none" if current else "pid2-readback-mismatch"


def main_for(*, converge):
    request = None
    answer = {"changed": False, "mutation_performed": False, "observed": None,
              "could_change_to": {"target": "enabled declared routine"}, "attempt": {"attempted": False}}
    try:
        request = _envelope.read_fields("routine_name", quiet_on_tty=True)
        signal = _act(request.payload.get("routine_name"), converge, answer)
    except _envelope.EnvelopeError as exc:
        signal = str(exc) if str(exc) in _ENVELOPE_SIGNALS else "agathodaimon-stop-raised"
    except ContinuityFailure as exc:
        signal = str(exc)
    current = signal == "none"
    drifted = not converge and signal == "pid2-routine-drifted"
    ok = current or drifted
    outcome = "current" if current else "drifted" if drifted else "failed"
    answer.update(ok=ok, outcome=outcome, first_missing_signal=nullable_signal(signal),
                  final_receipt={"ok": ok, "first_missing_signal": nullable_signal(signal)})
    return emit(_envelope.attach(answer, request) if request is not None else answer)