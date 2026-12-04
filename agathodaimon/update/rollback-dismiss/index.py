"""Dismiss a named stuck rollback press through Harmonia."""

import json
import os
import re
import subprocess

from agathodaimon import _deed, _envelope

_RUN_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_PREFIX = "agathodaimon-update-rollback-dismiss-"
_STOP_RAISED = "agathodaimon-stop-raised"
_ENGINE_SIGNAL = re.compile(
    r"(?<![\w-])(?:rollback-dismiss-(?:absent|run-id-mismatch)"
    r"|rollback-shadow-(?:record-present|cleanup-failed))(?![\w-])"
)


def _emit(run_id, signal, *, removed_shadows=0):
    ok = signal == "none"
    _deed.send("sbin", "update-rollback-dismiss", ok,
               outcome="changed" if ok else None, signal=signal)
    print(json.dumps({
        "ok": ok,
        "run_id": run_id,
        "dismissed": ok,
        "removed_shadows": removed_shadows,
        "mutationPerformed": ok,
        "exceptionType": "",
        "firstMissingSignal": signal,
    }, sort_keys=True))
    return 0 if ok else 1


def main(argv=None):
    del argv
    try:
        request = _envelope.read()
    except (_envelope.EnvelopeError, UnicodeError, RecursionError):
        return _emit(None, _PREFIX + "arguments-invalid")
    payload = request.value.get("payload") if request.envelope else request.value
    if not isinstance(payload, dict) or "run_id" not in payload:
        return _emit(None, _PREFIX + "arguments-invalid")
    run_id = payload["run_id"]
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        return _emit(None, _PREFIX + "run-id-invalid")

    harmonia_bin = os.environ.get("HARMONIA_BIN") or "/usr/local/bin/harmonia"
    try:
        result = subprocess.run([harmonia_bin, "rollback-dismiss", "--run-id", run_id, "--json"],
                                capture_output=True, text=True, check=False)
    except (OSError, UnicodeError):
        return _emit(run_id, _STOP_RAISED)
    if result.returncode != 0:
        match = _ENGINE_SIGNAL.search(result.stderr) or _ENGINE_SIGNAL.search(result.stdout)
        return _emit(run_id, match.group() if match else _STOP_RAISED)

    try:
        data = json.loads(result.stdout)
        removed_shadows = (int(data.get("removed_shadows", 0))
                           if isinstance(data, dict) and data.get("dismissed") is True else None)
    except (TypeError, ValueError, OverflowError, RecursionError):
        removed_shadows = None
    if removed_shadows is None:
        return _emit(run_id, _STOP_RAISED)
    return _emit(run_id, "none", removed_shadows=removed_shadows)


if __name__ == "__main__":
    raise SystemExit(main())
