"""Project a single Rebus command's reply onto the shared staff receipt."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.run import run

_POSTURES = ("open-home", "armored-wild")
_FAILURE = {"status": "rebis-status-failed", "toggle": "rebis-transition-failed"}


def _receipt(action, attempt, signal="none", *, observed=None, final=None, mutation=False):
    targets = list(_POSTURES) if attempt == "toggle" else [attempt] if attempt in _POSTURES else []
    return {
        "schema": "caduceus.staff.receipt.v1",
        "stop": {"noun": "network/rebis", "verb": action},
        "ok": signal == "none",
        "observed": observed,
        "could-change": targets,
        "attempt": attempt,
        "final": final,
        "firstMissingSignal": signal,
        "mutationPerformed": mutation,
    }


def _status(value):
    posture = value.get("posture")
    last = value.get("last_posture")
    replay = value.get("replay_needed")
    running = value.get("tailscale_running")
    if (posture not in _POSTURES or (last is not None and last not in _POSTURES)
            or not isinstance(replay, bool) or not isinstance(running, bool)):
        # Older Rebus builds don't report Tailscale. Don't display that as disconnected.
        return _receipt("status", "status", "rebis-output-invalid")
    observed = {"posture": posture, "lastPosture": last, "replayNeeded": replay,
                "tailscaleRunning": running}
    return _receipt("status", "status", observed=observed, final={**observed, "installed": True})


def _toggle(command, code, value):
    posture = value.get("current_posture")
    previous = value.get("previous_posture")
    running = value.get("tailscale_running")
    dimension = value.get("failed_dimension")
    observed = {"posture": previous} if previous in _POSTURES else None
    final = None
    if (posture in _POSTURES and (previous is None or previous in _POSTURES)
            and isinstance(running, bool) and (dimension is None or isinstance(dimension, str))):
        final = {"posture": posture, "previousPosture": previous,
                 "tailscaleRunning": running, "failedDimension": dimension}

    if dimension == "secure-membrane":
        signal, changed = "rebis-tailscale-not-running", False
    elif code != 0 or value.get("ok") is False:
        signal, changed = "rebis-transition-failed", None
    elif value.get("ok") is not True or dimension is not None or posture not in _POSTURES:
        signal, changed = "rebis-output-invalid", None
    else:
        # The transition report can confirm the act even if it lacks a required display field.
        signal, changed = ("none" if final is not None else "rebis-output-invalid"), True
    return _receipt("toggle", command, signal, observed=observed, final=final, mutation=changed)


def _cross(action, command):
    missing = _receipt(action, command, "rebis-binary-missing", final={"installed": False})
    binary = shutil.which(os.environ.get("REBIS_BIN", "/usr/local/bin/rebus"))
    if binary is None:
        return missing
    argv = [binary, command]
    state_dir = os.environ.get("REBIS_STATE_DIR")
    if state_dir is not None:
        argv.extend(("--state-dir", state_dir))
    unknown_change = None if action == "toggle" else False
    try:
        result = run(argv, stdin=subprocess.DEVNULL, text=False, discard_stderr=True, timeout=25)
    except FileNotFoundError:
        return missing
    except OSError:
        return _receipt(action, command, _FAILURE[action])
    except subprocess.TimeoutExpired:
        return _receipt(action, command, _FAILURE[action], mutation=unknown_change)

    if action == "status" and result.returncode != 0:
        return _receipt(action, command, _FAILURE[action])
    try:
        value = json.loads(result.stdout)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        return _receipt(action, command, "rebis-output-invalid", mutation=unknown_change)
    return _status(value) if action == "status" else _toggle(command, result.returncode, value)


def main(action):
    fields = ("posture",) if action == "toggle" else ()
    try:
        request = _envelope.read_fields(*fields)
    except (_envelope.EnvelopeError, RecursionError):
        receipt = _receipt(action, "read-envelope", _FAILURE[action])
    else:
        if action == "status":
            receipt = _cross(action, action)
        else:
            command = request.payload.get("posture", "toggle")
            payload = request.value.get("payload") if request.envelope else None
            if (command not in (*_POSTURES, "toggle")
                    or (payload is not None and not isinstance(payload, dict))):
                receipt = _receipt(action, "validate-posture", _FAILURE[action])
            else:
                receipt = _cross(action, command)
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, ensure_ascii=False))
    return 0 if receipt["ok"] else 1
