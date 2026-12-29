"""The Passwordless sudo control in the Settings sidebar header."""
from __future__ import annotations

from typing import Any

from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common_requests import _background, _direct_request, _receipt_ok, _refusal_signal, _settings_request

PLUG = None
_DOOR = "/api/v1/access/sudo/mode"
_UNAVAILABLE = "Passwordless sudo unavailable"


def _read_mode() -> bool:
    receipt = _direct_request(_DOOR)
    value = receipt.get("passwordless_sudo")
    if not _receipt_ok(receipt) or not isinstance(value, bool):
        raise RuntimeError(_UNAVAILABLE)
    return value


def _write_mode(button: Any, desired: bool) -> dict[str, Any] | None:
    payload = {"passwordless_sudo": desired}
    stale_attendance = GATE.attendance
    receipt = _settings_request(_DOOR, payload)
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
        if not GATE.reopen_inline(button, stale_attendance=stale_attendance):
            return None
        receipt = _settings_request(_DOOR, payload)
    return receipt


def build_indicator() -> Any:
    from gi.repository import Adw, GLib, Gtk

    button = Gtk.Button(icon_name="utilities-terminal-symbolic")
    current: bool | None = None

    def show_mode(value: bool | None) -> None:
        nonlocal current
        current = value
        label = _UNAVAILABLE if value is None else f"Passwordless sudo: {'On' if value else 'Off'}"
        button.set_tooltip_text(label)
        button.update_property([Gtk.AccessibleProperty.LABEL], [label])
        if value is True:
            button.add_css_class("suggested-action")
        else:
            button.remove_css_class("suggested-action")
        button.set_sensitive(value is not None)

    def show_refusal(body: str) -> None:
        if not button.get_mapped():
            return
        dialog = Adw.AlertDialog(heading="Couldn't change Passwordless sudo", body=body)
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.present(button)

    def refresh(expected: bool | None = None) -> None:
        button.set_sensitive(False)

        def finished(value: bool | None, error: str | None) -> bool:
            show_mode(value if error is None else None)
            if expected is not None and current is not expected:
                show_refusal("The requested setting could not be confirmed.")
            return False

        _background(GLib, _read_mode, finished)

    def clicked(_button: Any) -> None:
        if current is None or not button.get_sensitive():
            return
        desired = not current
        button.set_sensitive(False)

        def finished(receipt: dict[str, Any] | None, error: str | None) -> bool:
            if error is not None or (receipt is not None and not _receipt_ok(receipt)):
                show_refusal("The system service could not change the setting.")
                refresh()
            elif receipt is None:
                show_refusal("The Appliance PIN was not confirmed. Nothing was changed.")
                refresh()
            else:
                refresh(expected=desired)
            return False

        _background(GLib, lambda: _write_mode(button, desired), finished)

    button.connect("clicked", clicked)
    show_mode(None)
    refresh()
    return button
