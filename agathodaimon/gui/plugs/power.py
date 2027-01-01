"""Power controls in the Settings sidebar header."""
from __future__ import annotations

import json
from http.client import HTTPException
from typing import Any

from agathodaimon.gui.plugs._attendance import GATE, PIN_REFUSALS
from agathodaimon.gui.plugs import _common
from agathodaimon.gui.plugs._common import _background, _receipt_ok, _refusal_signal

PLUG = None


def _post(verb: str) -> dict[str, Any]:
    try:
        status, _, raw = _common._local_request("/api/v1/appliance/power/" + verb,
            method="POST", body=b"{}", headers={"Content-Type": "application/json", **GATE.headers()}, timeout=30)
        receipt = json.loads(raw)
    except (OSError, HTTPException, ValueError, UnicodeDecodeError) as error:
        raise RuntimeError("Could not get a readable response from the system service") from error
    if not isinstance(receipt, dict):
        raise RuntimeError("The system service returned an invalid response")
    if not 200 <= status < 300 and _receipt_ok(receipt):
        raise RuntimeError(f"The system service declined the request (HTTP {status})")
    return receipt


def _confirmed_post(button: Any, verb: str) -> dict[str, Any]:
    if verb == "reboot":
        body = "Enter your PIN to restart this device."
        refusal = "Not restarted: the PIN was not confirmed."
    else:
        body = "Enter your PIN to shut down this device."
        refusal = "Not shut down: the PIN was not confirmed."
    pin = None
    try:
        pin = GATE.pin_confirm(button, body)
        if pin is None:
            raise RuntimeError(refusal)
        with GATE.lock:
            if not GATE.attendance:
                GATE.open(pin)
        receipt = _post(verb)
        # Only an explicit PIN refusal makes replay safe; transport errors escape.
        if not _receipt_ok(receipt) and _refusal_signal(receipt) in PIN_REFUSALS:
            with GATE.lock:
                GATE.open(pin)
            return _post(verb)
        return receipt
    finally:
        pin = None


def build_indicator() -> Any:
    from gi.repository import Adw, Gio, GLib, Gtk

    button = Gtk.MenuButton(icon_name="system-shutdown-symbolic", tooltip_text="Power")
    button.update_property([Gtk.AccessibleProperty.LABEL], ["Power"])
    state = {"busy": False, "dialog": None}

    def unmapped(_widget: Any) -> None:
        dialog = state["dialog"]
        if dialog is not None:
            dialog.close()

    button.connect("unmap", unmapped)

    def show_refusal(signal: str) -> None:
        if not button.get_mapped():
            return
        dialog = Adw.AlertDialog(heading="Couldn't complete this action", body=signal)
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.present(button)

    def act(verb: str) -> None:
        if state["busy"]:
            return
        state["busy"] = True

        def finished(receipt: dict[str, Any] | None, error: str | None) -> bool:
            state["busy"] = False
            if error:
                show_refusal(error)
            elif receipt is not None and not _receipt_ok(receipt):
                signal = _refusal_signal(receipt)
                show_refusal(f"The device refused the request: {signal}" if signal else
                             "This device did not accept the power request.")
            return False

        _background(GLib, lambda: _confirmed_post(button, verb), finished)

    def confirm(heading: str, label: str, verb: str) -> None:
        if state["busy"] or state["dialog"] is not None or not button.get_mapped():
            return
        dialog = Adw.AlertDialog(heading=heading, body="Everything on it stops until it comes back.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", label)
        dialog.set_response_appearance("confirm", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("confirm")
        dialog.set_close_response("cancel")
        def responded(_dialog: Any, response: str) -> None:
            state["dialog"] = None
            if response == "confirm" and button.get_mapped():
                act(verb)

        state["dialog"] = dialog
        dialog.connect("response", responded)
        dialog.present(button)

    menu = Gio.Menu()
    actions = Gio.SimpleActionGroup()
    for label, heading, confirm_label, verb in (
        ("Restart…", "Restart this device?", "Restart", "reboot"),
        ("Shut down…", "Shut down this device?", "Shut Down", "poweroff"),
    ):
        action = Gio.SimpleAction.new(verb, None)
        action.connect("activate", lambda _action, _param, h=heading, c=confirm_label, v=verb: confirm(h, c, v))
        actions.add_action(action)
        menu.append(label, f"power.{verb}")
    button.insert_action_group("power", actions)
    button.set_popover(Gtk.PopoverMenu.new_from_model(menu))
    return button
