"""Dismiss a named stuck rollback press through Harmonia."""

import json
import re

from agathodaimon import _deed, _envelope
from agathodaimon.lib import harmonia_band
from agathodaimon._nidus.receipt_fields import nullable_signal

_RUN_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_PREFIX = "agathodaimon-update-rollback-dismiss-"
_STOP_RAISED = "agathodaimon-stop-raised"


def _emit(run_id, signal, *, removed_shadows=0):
    ok = signal == "none"
    _deed.send("sbin", "update-rollback-dismiss", ok,
               outcome="changed" if ok else None, signal=signal)
    print(json.dumps({
        "ok": ok,
        "run_id": run_id,
        "dismissed": ok,
        "removed_shadows": removed_shadows,
        "mutation_performed": ok,
        "exceptionType": "",
        "first_missing_signal": nullable_signal(signal),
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

    try:
        returncode, receipt = harmonia_band.run_envelope("rollback-dismiss", flags={"run_id": run_id})
    except (OSError, ValueError, RecursionError):
        return _emit(run_id, _STOP_RAISED)

    signal = nullable_signal(receipt.get("first_missing_signal"))
    if returncode != 0 or receipt.get("ok") is False:
        if not isinstance(signal, str) or not signal.strip() or signal == "none":
            signal = _STOP_RAISED
        return _emit(run_id, signal)

    payload = receipt.get("payload")
    if (receipt.get("ok") is not True or signal not in (None, "none")
            or not isinstance(payload, dict) or payload.get("dismissed") is not True):
        return _emit(run_id, _STOP_RAISED)
    count = payload.get("removed_shadows", 0)
    if isinstance(count, bool):
        return _emit(run_id, _STOP_RAISED)
    try:
        removed_shadows = int(count)
    except (TypeError, ValueError, OverflowError):
        return _emit(run_id, _STOP_RAISED)
    return _emit(run_id, "none", removed_shadows=removed_shadows)


if __name__ == "__main__":
    raise SystemExit(main())
