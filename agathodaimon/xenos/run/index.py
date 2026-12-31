"""Thin Caduceus staff-envelope caller for caduceus-xenos-run."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Sequence

from agathodaimon._envelope import EnvelopeError, attach, read_fields
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.receipt_fields import nullable_signal

LAUNCHER = Path("/usr/local/sbin/agathodaimon/caduceus-xenos-run")


def _receipt(first_missing_signal: str) -> dict[str, object]:
    return {"ok": False, "first_missing_signal": nullable_signal(first_missing_signal)}


def _emit(result: dict, band: str | None) -> int:
    if band is not None:
        from agathodaimon._nidus.receipt import stamp_receipt

        result = stamp_receipt(result, band)
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None, *, band: str | None = None) -> int:
    del argv
    try:
        request = read_fields("id", "band")
    except EnvelopeError as exc:
        if band is not None:
            return _emit(_receipt(str(exc)), band)
        print(json.dumps(_receipt(str(exc)), separators=(",", ":")))
        return 0
    xenos_id = request.payload.get("id")
    guest_band = request.payload.get("band")
    if not isinstance(xenos_id, str) or not xenos_id:
        result = _receipt("xenos-id-missing")
    elif not isinstance(guest_band, str) or not guest_band:
        result = _receipt("xenos-band-missing")
    else:
        try:
            completed = nidus_run(
                [str(LAUNCHER), xenos_id, "band", guest_band],
                input=request.raw_envelope,
                timeout=None,
            )
        except OSError:
            result = _receipt("xenos-run-launcher-unavailable")
        else:
            try:
                parsed = json.loads(completed.stdout)
            except (TypeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                result = parsed
            else:
                result = _receipt("xenos-run-launcher-response-invalid")
            if completed.returncode != 0 and result.get("ok") is not False:
                result = _receipt("xenos-run-launcher-exit-nonzero")
    return _emit(attach(result, request), band)


if __name__ == "__main__":
    raise SystemExit(main())
