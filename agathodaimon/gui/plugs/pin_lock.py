"""Read and change the Appliance PIN requirement for the Keys page."""
from __future__ import annotations

from typing import Any

from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common_requests import _read_gate_status, _receipt_ok, _refusal_signal, _settings_request

PLUG = None
SET_DOOR = "/api/v1/appliance/exousia-attendance/set-the-pin-required-flag-by-its-pin-required"


def read_required() -> bool:
    gate = _read_gate_status()
    pin = gate.get("pin")
    if (not _receipt_ok(gate) or not isinstance(pin, dict) or pin.get("readable") is False
            or not isinstance(pin.get("pin_required"), bool)):
        raise RuntimeError("Appliance PIN requirement unavailable")
    return pin["pin_required"]


def write_required(parent: Any, desired: bool) -> dict[str, Any] | None:
    if desired:
        # Preserve explicit PIN verification when turning the requirement back on
        # without attendance, even though the appliance is currently unlocked.
        with GATE.lock:
            if not GATE.attendance:
                pin = GATE.pin_confirm(parent, "Enter your Appliance PIN to require it from now on.")
                if pin is None:
                    return None
                try:
                    GATE.open(pin)
                finally:
                    pin = ""
    elif not GATE.attendance:
        if not GATE.reopen_inline(parent, body="Enter your Appliance PIN to turn off the PIN requirement.",
                                  stale_attendance=""):
            return None
    payload = {"pin_required": desired}
    stale_attendance = GATE.attendance
    receipt = _settings_request(SET_DOOR, payload)
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
        if not GATE.reopen_inline(parent, stale_attendance=stale_attendance):
            return None
        receipt = _settings_request(SET_DOOR, payload)
    return receipt
