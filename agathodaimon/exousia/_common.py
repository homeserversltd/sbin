import json
import os
import subprocess
import sys
from pathlib import Path

from agathodaimon._envelope import EnvelopeError, attach, read, redact_text
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.receipt_fields import nullable_signal


class MalformedInput(ValueError):
    pass


class ExousiaUnprovisioned(RuntimeError):
    pass


_last_request = None
_last_request_pin = None
_REDACTED = "[REDACTED]"
_SAFE_LAUNCHER_MESSAGE = object()


def _safe_stderr_line(stderr, secrets):
    if not isinstance(stderr, str):
        return _REDACTED
    secrets = tuple(secret for secret in secrets if isinstance(secret, str) and secret)
    line = redact_text(stderr, secrets=secrets, min_substring=1)
    line = next((line for line in reversed(line.splitlines()) if line.strip()), "")
    return line[:512]


def _safe_exception_details(exc):
    exception_class = " ".join(type(exc).__name__.splitlines())
    message = str(exc)
    if getattr(exc, "_exousia_safe_message", None) is not _SAFE_LAUNCHER_MESSAGE:
        if isinstance(_last_request_pin, str) and _last_request_pin:
            message = redact_text(message, secrets=(_last_request_pin,), min_substring=1)
    # Keep the generic diagnostic on one line, followed by run()'s fixed line.
    message = " ".join(message.splitlines())
    return exception_class, message[:512]


def _launcher_error(message):
    error = RuntimeError(message)
    setattr(error, "_exousia_safe_message", _SAFE_LAUNCHER_MESSAGE)
    return error


def text(value, name):
    item = value.get(name)
    if not isinstance(item, str) or not item or len(item) > 512:
        raise MalformedInput(name + " missing or invalid")
    return item


def payload(fields):
    global _last_request, _last_request_pin
    try:
        _last_request = read(known_fields=tuple(fields), declared_flags=tuple(fields))
    except EnvelopeError as exc:
        raise MalformedInput(str(exc)) from exc
    pin = _last_request.payload.get("pin")
    _last_request_pin = pin if isinstance(pin, str) and pin else None
    return _last_request.payload


def invoke_library(verb, value):
    secrets = [
        value.get(name)
        for name in ("pin", "oldPin", "newPin")
        if isinstance(value.get(name), str) and value.get(name)
    ]
    shelf = Path(__file__).resolve().parents[2]
    python = os.environ.get("AGATHODAIMON_PYTHON") or "/var/lib/caduceus/venv/bin/python3"
    if not os.access(python, os.X_OK):
        python = "python3"
    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(shelf), existing_pythonpath) if part
    )
    command = [python, "-m", "agathodaimon.lib.bind_derived", verb]
    completed = nidus_run(
        command,
        input=json.dumps(value, separators=(",", ":")),
        env=env,
        cwd=str(shelf),
        timeout=None,
    )
    child_stderr = (
        _REDACTED
        if "oldPin" in value or "newPin" in value
        else _safe_stderr_line(completed.stderr, secrets)
    )
    response_error = (
        "invalid exousia staff response "
        f"exit={completed.returncode} stderr={child_stderr}"
    )
    try:
        result = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise _launcher_error(response_error) from exc
    if not isinstance(result, dict):
        raise _launcher_error(response_error)
    # The real launchers use rc=1 for valid negative JSON outcomes.
    return result


def _unprovisioned(result):
    signal = nullable_signal(result.get("first_missing_signal"))
    if result.get("ok") is False and isinstance(signal, str) and signal:
        raise ExousiaUnprovisioned(signal)


def bind():
    payload(set())
    result = invoke_library("bind", {})
    _unprovisioned(result)
    public_key, epoch = result.get("publicKey"), result.get("epoch")
    if result.get("ok") is not True or not isinstance(public_key, str) or not isinstance(epoch, str):
        raise RuntimeError("invalid caduceus bind response")
    return {"ok": True, "publicKey": public_key, "epoch": epoch}


def verify():
    global _last_request
    from agathodaimon.lib.sacred_credential.index import (
        CaduceusAccessRefused,
        verify_caduceus_pin,
    )

    _last_request = read(known_fields=("pin",))
    pin = _last_request.payload.get("pin")
    if not isinstance(pin, str) or not pin or len(pin) > 512:
        return {"ok": False, "verified": False, "first_missing_signal": "exousia-pin-required"}
    try:
        verified = verify_caduceus_pin(pin)
    except CaduceusAccessRefused as exc:
        signal = str(exc)
        if signal == "exousia-pin-invalid":
            signal = "exousia-pin-required"
        elif signal in {"exousia-pin-absent", "exousia-pin-malformed",
                        "agathodaimon-config-unavailable", "agathodaimon-config-unreadable",
                        "agathodaimon-config-malformed", "agathodaimon-scratch-root-invalid"}:
            signal = "exousia-pin-not-yet-provisioned"
        elif signal != "agathodaimon-staff-root-required":
            raise
        return {"ok": False, "verified": False, "first_missing_signal": nullable_signal(signal)}
    return {"ok": True, "verified": verified, "first_missing_signal": None}


def execute(action):
    if action == "bind":
        return bind()
    if action == "verify":
        return verify()
    raise MalformedInput("unknown exousia verb")


def run(action, argv=None):
    global _last_request, _last_request_pin
    _last_request = None
    _last_request_pin = None
    if action == "verify":
        try:
            if argv:
                raise MalformedInput("one exousia verb is required")
            result = verify()
        except (ValueError, RuntimeError) as exc:
            result = {"ok": False, "verified": False,
                      "first_missing_signal": "agathodaimon-stop-raised",
                      "exceptionType": type(exc).__name__}
        if _last_request is not None:
            try:
                result = attach(result, _last_request)
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                result = {"ok": False, "verified": False,
                          "first_missing_signal": "agathodaimon-stop-raised",
                          "exceptionType": type(exc).__name__}
        print(json.dumps(result, separators=(",", ":")))
        return 0
    try:
        if argv:
            raise MalformedInput("one exousia verb is required")
        result = execute(action)
        if _last_request is not None:
            result = attach(result, _last_request)
    except MalformedInput as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ExousiaUnprovisioned as exc:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(exc))}
        if _last_request is not None:
            result = attach(result, _last_request)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError) as exc:
        exception_class, message = _safe_exception_details(exc)
        print(
            f"exousia internal failure: {exception_class}: {message}",
            file=sys.stderr,
        )
        print("exousia internal failure", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":")))
    return 0
