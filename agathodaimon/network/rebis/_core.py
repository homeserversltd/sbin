"""Project a single Rebis command's reply onto the shared staff receipt."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.run import run
from agathodaimon._nidus.receipt_fields import nullable_signal

_POSTURES = ("open-home", "armored-wild")
_FAILURE = {"status": "rebis-status-failed", "toggle": "rebis-transition-failed"}
_TAILSCALE_PROOFS = (
    "secure-membrane:tailscale-running-on-tailscale0",
    "firewall:rebis-armored-table-present-and-tailscale-running",
)


def _receipt(attempt, signal="none", *, observed=None, final=None, mutation=False,
             attempted: bool = False):
    # The staff front door supplies the shared receipt schema and stop identity.
    targets = list(_POSTURES) if attempt == "toggle" else [attempt] if attempt in _POSTURES else []
    return {
        "ok": signal == "none",
        "observed": observed,
        "could-change": targets,
        "attempt": attempt if isinstance(attempt, dict) else {"action": attempt, "attempted": bool(attempted)},
        "final": final,
        "first_missing_signal": nullable_signal(signal),
        "mutation_performed": mutation,
    }


def _status(value):
    posture = value.get("posture")
    last = value.get("last_posture")
    replay = value.get("replay_needed")
    running = value.get("tailscale_running")
    if (posture not in _POSTURES or (last is not None and last not in _POSTURES)
            or not isinstance(replay, bool) or not isinstance(running, bool)):
        # Older Rebis builds don't report Tailscale. Don't display that as disconnected.
        return _receipt("status", "rebis-output-invalid", attempted=False)
    observed = {"posture": posture, "lastPosture": last, "replayNeeded": replay,
                "tailscaleRunning": running}
    return _receipt("status", observed=observed, final={**observed, "installed": True}, attempted=False)


def _toggle(command, code, value):
    posture = value.get("current_posture")
    previous = value.get("previous_posture")
    running = value.get("tailscale_running")
    dimension = value.get("failed_dimension")
    observed = {"posture": previous} if previous in _POSTURES else None
    final = None
    if (posture in _POSTURES and (previous is None or previous in _POSTURES)
            and (running is None or isinstance(running, bool))
            and (dimension is None or isinstance(dimension, str))):
        final = {"posture": posture, "previousPosture": previous, "failedDimension": dimension}
        # An armored transition verifies Tailscale; Open Home does not.
        # Project this receipt's observation only, without a second command.
        facts = value.get("verified_facts")
        if dimension == "secure-membrane":
            final["tailscaleRunning"] = False
        elif isinstance(running, bool):
            final["tailscaleRunning"] = running
        elif (code == 0 and value.get("ok") is True and posture == "armored-wild"
              and isinstance(facts, list) and any(fact in facts for fact in _TAILSCALE_PROOFS)):
            final["tailscaleRunning"] = True

    if dimension == "secure-membrane":
        signal, changed = "rebis-tailscale-not-running", False
    elif code != 0 or value.get("ok") is False:
        signal, changed = "rebis-transition-failed", None
    elif value.get("ok") is not True or dimension is not None or final is None:
        signal, changed = "rebis-output-invalid", None
    else:
        signal, changed = "none", True
    return _receipt(command, signal, observed=observed, final=final, mutation=changed,
                    attempted=dimension != "secure-membrane")


def _cross(action, command):
    missing = _receipt(command, "rebis-binary-missing", final={"installed": False}, attempted=False)
    binary = shutil.which(os.environ.get("REBIS_BIN", "/usr/local/bin/rebis"))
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
        return _receipt(command, _FAILURE[action], attempted=False)
    except subprocess.TimeoutExpired:
        return _receipt(command, _FAILURE[action], mutation=unknown_change,
                        attempted=action == "toggle")

    if action == "status" and result.returncode != 0:
        return _receipt(command, _FAILURE[action], attempted=False)
    try:
        value = json.loads(result.stdout)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        return _receipt(command, "rebis-output-invalid", mutation=unknown_change,
                        attempted=action == "toggle")
    return _status(value) if action == "status" else _toggle(command, result.returncode, value)


def main(action):
    fields = ("posture",) if action == "toggle" else ()
    try:
        request = _envelope.read_fields(*fields)
    except (_envelope.EnvelopeError, RecursionError):
        receipt = _receipt("read-envelope", _FAILURE[action], attempted=False)
    else:
        if action == "status":
            receipt = _cross(action, action)
        else:
            command = request.payload.get("posture", "toggle")
            payload = request.value.get("payload") if request.envelope else None
            if (command not in (*_POSTURES, "toggle")
                    or (payload is not None and not isinstance(payload, dict))):
                receipt = _receipt("validate-posture", _FAILURE[action], attempted=False)
            else:
                receipt = _cross(action, command)
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, ensure_ascii=False))
    return 0 if receipt["ok"] else 1
