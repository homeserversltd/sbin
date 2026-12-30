"""Read and change Passwordless sudo for the Keys page."""
from __future__ import annotations

from typing import Any

from . import pin_lock
from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common_requests import _direct_request, _receipt_ok, _refusal_signal, _settings_request

PLUG = None
_DOOR = "/api/v1/access/sudo/mode"


def read_mode() -> bool:
    receipt = _direct_request(_DOOR)
    value = receipt.get("passwordless_sudo")
    if not _receipt_ok(receipt) or not isinstance(value, bool):
        raise RuntimeError("Passwordless sudo unavailable")
    return value


def write_mode(parent: Any, desired: bool) -> dict[str, Any] | None:
    payload = {"passwordless_sudo": desired}
    if pin_lock.read_required() and not GATE.attendance:
        if not GATE.reopen_inline(parent, body="Enter your Appliance PIN to change Passwordless sudo.",
                                  stale_attendance=""):
            return None
    stale_attendance = GATE.attendance
    receipt = _settings_request(_DOOR, payload)
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
        if not GATE.reopen_inline(parent, stale_attendance=stale_attendance):
            return None
        receipt = _settings_request(_DOOR, payload)
    return receipt
