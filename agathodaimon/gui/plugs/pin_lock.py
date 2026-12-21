"""The household PIN switch in the Settings sidebar header."""
from __future__ import annotations

from typing import Any

from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common import _background, _read_gate_status, _receipt_ok, _refusal_signal, _settings_request

PLUG = None
SET_DOOR = "/api/v1/appliance/exousia-attendance/set-the-pin-required-flag-by-its-pin-required"


def build_indicator() -> Any:
    from gi.repository import Adw, GLib, Gtk

    button = Gtk.Button(icon_name="changes-allow-symbolic", tooltip_text="PIN setting unavailable")
    button.update_property([Gtk.AccessibleProperty.LABEL], ["PIN setting unavailable"])
    button.set_sensitive(False)
    state: dict[str, Any] = {"value": None, "busy": True}

    def read() -> bool:
        gate = _read_gate_status()
        pin = gate.get("pin")
        if not _receipt_ok(gate) or not isinstance(pin, dict) or not isinstance(pin.get("pin_required"), bool):
            raise RuntimeError("PIN setting unavailable")
        return pin["pin_required"]

    def read_finished(value: bool | None, error: str | None) -> bool:
        state["busy"] = False
        if error is not None or not isinstance(value, bool):
            button.set_tooltip_text("PIN setting unavailable")
            button.update_property([Gtk.AccessibleProperty.LABEL], ["PIN setting unavailable"])
            button.set_sensitive(False)
            return False
        state["value"] = value
        label = "PIN required" if value else "PIN not required"
        button.set_icon_name("changes-prevent-symbolic" if value else "changes-allow-symbolic")
        button.set_tooltip_text(label)
        button.update_property([Gtk.AccessibleProperty.LABEL], [label])
        button.set_sensitive(True)
        return False

    def refresh() -> None:
        state["busy"] = True
        button.set_sensitive(False)
        _background(GLib, read, read_finished)

    def show_refusal(signal: str, *, unconfirmed: bool = False) -> None:
        if not button.get_mapped():
            return
        body = ("The PIN was not confirmed. Nothing was changed." if unconfirmed else
                "The PIN setting could not be changed.")
        dialog = Adw.AlertDialog(heading="Couldn't change the PIN setting", body=body)
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.present(button)

    def clicked(_button: Any) -> None:
        if state["busy"] or not button.get_sensitive() or not isinstance(state["value"], bool):
            return
        desired = not state["value"]
        state["busy"] = True
        button.set_sensitive(False)

        def work() -> tuple[str, dict[str, Any] | None]:
            if desired:
                with GATE.lock:
                    if not GATE.attendance:
                        pin = GATE.pin_confirm(button, "Enter your PIN to require it from now on.")
                        if pin is None:
                            return "cancel", None
                        try:
                            GATE.open(pin)
                        finally:
                            pin = ""
            stale_attendance = GATE.attendance
            receipt = _settings_request(SET_DOOR, {"pin_required": desired})
            if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
                if not GATE.reopen_inline(button, stale_attendance=stale_attendance):
                    return "cancel", None
                receipt = _settings_request(SET_DOOR, {"pin_required": desired})
            return "write", receipt

        def finished(result: tuple[str, dict[str, Any] | None] | None, error: str | None) -> bool:
            if result is not None and result[0] == "cancel":
                state["busy"] = False
                button.set_sensitive(True)
                show_refusal("", unconfirmed=True)
                return False
            receipt = result[1] if result is not None else None
            if error is not None or receipt is None or not _receipt_ok(receipt):
                show_refusal(_refusal_signal(receipt) if receipt is not None else "")
            refresh()
            return False

        _background(GLib, work, finished)

    button.connect("clicked", clicked)
    refresh()
    return button
