"""Read and change SSH settings for the Keys page."""
from __future__ import annotations

from typing import Any

from . import pin_lock
from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common_requests import _direct_request, _receipt_ok, _refusal_signal, _settings_request

PLUG = None
_DOOR = "/api/v1/settings/ssh"
_SERVICE_TIMEOUT = 605  # The service arpeggio has a 600-second deadline.


def _read_field(section: str, name: str) -> Any:
    receipt = _direct_request(f"{_DOOR}/status", method="GET")
    if not _receipt_ok(receipt) or _refusal_signal(receipt):
        return None
    readback = receipt.get("readback")
    values = readback.get(section) if isinstance(readback, dict) else None
    return values.get(name) if isinstance(values, dict) else None


def read_service() -> bool:
    active = _read_field("service", "active")
    if not isinstance(active, bool):
        raise RuntimeError("Could not read SSH service status")
    return active


def read_password_auth() -> bool:
    effective = _read_field("effective", "PasswordAuthentication")
    if effective not in ("yes", "no"):
        raise RuntimeError("Could not read SSH password authentication")
    return effective == "yes"


def _write(parent: Any, path: str, setting: str, timeout: int) -> dict[str, Any] | None:
    prompt = f"Enter your Appliance PIN to change {setting}."
    if not GATE.attendance and pin_lock.read_required():
        if not GATE.reopen_inline(parent, body=prompt, stale_attendance=""):
            return None
    stale_attendance = GATE.attendance
    receipt = _settings_request(path, {}, timeout=timeout)
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
        if not GATE.reopen_inline(parent, body=prompt, stale_attendance=stale_attendance):
            return None
        receipt = _settings_request(path, {}, timeout=timeout)
    return receipt


def write_service(parent: Any, desired: bool) -> dict[str, Any] | None:
    path = f"{_DOOR}/{'on' if desired else 'off'}"
    return _write(parent, path, "SSH Service", _SERVICE_TIMEOUT)


def write_password_auth(parent: Any, desired: bool) -> dict[str, Any] | None:
    path = f"{_DOOR}/password/{'on' if desired else 'off'}"
    return _write(parent, path, "SSH Password Auth", 30)
