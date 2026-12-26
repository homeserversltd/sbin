"""Power controls in the Settings sidebar header."""
from __future__ import annotations

import json
from http.client import HTTPException
from typing import Any

from agathodaimon.gui.plugs._attendance import GATE
from agathodaimon.gui.plugs import _common
from agathodaimon.gui.plugs._common import _background, _receipt_ok, _refusal_signal

PLUG = None


def _post(verb: str, pin: str | None = None) -> dict[str, Any]:
    try:
        data = json.dumps({"flags": {"exousia": {"pin": pin}}} if pin is not None else {}).encode("utf-8")
    finally:
        pin = None
    try:
        status, _, raw = _common._local_request("/api/v1/appliance/power/" + verb,
            method="POST", body=data, headers={"Content-Type": "application/json", **GATE.headers()}, timeout=30)
        receipt = json.loads(raw)
    except (OSError, HTTPException, ValueError, UnicodeDecodeError) as error:
        raise RuntimeError("Could not get a readable response from the system service") from error
    if not isinstance(receipt, dict):
        raise RuntimeError("The system service returned an invalid response")
    if not 200 <= status < 300 and _receipt_ok(receipt):
        raise RuntimeError(f"The system service declined the request (HTTP {status})")
    return receipt


def build_indicator() -> Any:
    from gi.repository import Adw, GLib, Gtk

    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
    state = {"busy": False, "dialog": None}

    def unmapped(_widget: Any) -> None:
        dialog = state["dialog"]
        if dialog is not None:
            dialog.close()

    box.connect("unmap", unmapped)

    def show_refusal(signal: str) -> None:
        if not box.get_mapped():
            return
        dialog = Adw.AlertDialog(heading="Couldn't complete this action", body=signal)
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.present(box)

    def act(verb: str) -> None:
        if state["busy"]:
            return
        state["busy"] = True

        def work() -> dict[str, Any]:
            if verb == "reboot":
                body = "Enter your PIN to restart this device."
                refusal = "Not restarted: the PIN was not confirmed."
            else:
                body = "Enter your PIN to shut down this device."
                refusal = "Not shut down: the PIN was not confirmed."
            pin = GATE.pin_confirm(box, body)
            if pin is None:
                raise RuntimeError(refusal)
            try:
                return _post(verb, pin)
            finally:
                pin = None

        def finished(receipt: dict[str, Any] | None, error: str | None) -> bool:
            state["busy"] = False
            if error:
                show_refusal(error)
            elif receipt is not None and not _receipt_ok(receipt):
                signal = _refusal_signal(receipt)
                show_refusal(f"The device refused the request: {signal}" if signal else
                             "This device did not accept the power request.")
            return False

        _background(GLib, work, finished)

    def confirm(button: Any, heading: str, label: str, verb: str) -> None:
        if state["busy"]:
            return
        dialog = Adw.AlertDialog(heading=heading, body="Everything on it stops until it comes back.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", label)
        dialog.set_response_appearance("confirm", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", lambda _dialog, response: act(verb) if response == "confirm" else None)
        dialog.present(button)

    for label, icon, heading, action, verb in (
        ("Shut down", "system-shutdown-symbolic", "Shut down this device?", "Shut Down", "poweroff"),
        ("Restart", "system-reboot-symbolic", "Restart this device?", "Restart", "reboot"),
    ):
        button = Gtk.Button(icon_name=icon, tooltip_text=label)
        button.update_property([Gtk.AccessibleProperty.LABEL], [label])
        button.connect("clicked", lambda item, h=heading, a=action, v=verb: confirm(item, h, a, v))
        box.append(button)
    return box
