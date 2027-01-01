from __future__ import annotations

import json
import socket
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from agathodaimon import _load_trace
from agathodaimon._nidus.receipt_fields import nullable_signal

_stream_seat = ContextVar("staff_stream_receipt_seat", default=None)


@contextmanager
def stream_receipt_seat(seat):
    """Carry the front door's seat for a stop that owns its stdout."""
    token = _stream_seat.set(seat)
    try:
        yield
    finally:
        _stream_seat.reset(token)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def emit(receipt: dict[str, Any]) -> int:
    receipt = _load_trace.enrich_reply(receipt)
    receipt.setdefault("ok", True)
    receipt.setdefault("timestamp", now_iso())
    receipt.setdefault("host", socket.gethostname())
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt.get("ok") else 1


def stamp_receipt(receipt, target, *, seat=None):
    """Stamp a stop receipt in place, optionally with the active seat."""
    if (not target or not isinstance(receipt, dict)
            or not isinstance(receipt.get("ok"), bool)
            or receipt.get("schema") == "caduceus.chord.receipt.v1"):
        return receipt
    receipt["schema"] = "caduceus.staff.receipt.v1"
    parts = target.split("/")
    receipt.setdefault("stop", {"noun": "/".join(parts[:-1]) if len(parts) > 1 else parts[0],
                                "verb": parts[-1] if len(parts) > 1 else ""})
    receipt.setdefault("observed", None)
    receipt.setdefault("could_change_to", None)
    receipt.setdefault("attempt", None)
    signal = nullable_signal(receipt.get("first_missing_signal"))
    receipt.setdefault("final_receipt", {"ok": receipt["ok"], "first_missing_signal": nullable_signal(signal)})
    if seat is None:
        seat = _stream_seat.get()
    if seat is not None:
        receipt.setdefault("seat", seat)
    return receipt
