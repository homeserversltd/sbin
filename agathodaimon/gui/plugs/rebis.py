"""Rebis posture controls through the Settings window's Caduceus attendance."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from . import _common
from ._attendance import PIN_REFUSALS

PLUG = {"id": "rebis", "title": "Rebis", "icon": "security-high-symbolic", "order": 45, "parent": None}

_STATUS = "/api/v1/network/rebis/status"
_TOGGLE = "/api/v1/network/rebis/toggle"
_POSTURES = {"open-home": "Open Home / Feminine", "armored-wild": "Armored / Masculine"}
_REFUSALS = {
    "rebis-binary-missing": "Rebis is not installed on this device.",
    "rebis-tailscale-not-running": "Tailscale is not running. Connect Tailscale, then try again.",
    "rebis-output-invalid": "Rebis did not report a complete posture and Tailscale status.",
    "exousia-pin-not-yet-provisioned": "Set up the appliance PIN before changing posture.",
}


def _request(change):
    url = urlsplit(_common.CADUCEUS_URL)
    try:
        local = url.hostname == "localhost" or ipaddress.ip_address(url.hostname or "").is_loopback
    except ValueError:
        local = False
    if (url.scheme != "http" or not local or url.username is not None or url.password is not None
            or url.path or url.query or url.fragment):
        raise RuntimeError("Caduceus must be on this device")
    # The shared request carries the pane's attendance and makes both calls as POSTs.
    return _common._settings_request(_TOGGLE if change else _STATUS, {})


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _common._page(Adw, PLUG)
    group = Adw.PreferencesGroup()
    page.add(group)
    posture = Adw.ActionRow(title="Network posture", subtitle="Reading…")
    tailscale = Adw.ActionRow(title="Tailscale", subtitle="Reading…")
    controls = Adw.ActionRow(title="Rebis actions")
    refresh = Gtk.Button(label="Refresh", valign=Gtk.Align.CENTER)
    toggle = Gtk.Button(label="Toggle posture", valign=Gtk.Align.CENTER)
    controls.add_suffix(refresh)
    controls.add_suffix(toggle)
    for row in (posture, tailscale, controls):
        group.add(row)

    busy = False
    available = False

    def show(final, *, transition=False):
        if not isinstance(final, dict):
            return False
        name = final.get("posture")
        if not isinstance(name, str) or name not in _POSTURES:
            return False
        running = final.get("tailscaleRunning")
        if isinstance(running, bool):
            connection = "Connected" if running else "Not connected"
        elif transition and "tailscaleRunning" not in final:
            connection = "Unknown — refresh to read"
        else:
            return False
        posture.set_subtitle(_POSTURES[name])
        tailscale.set_subtitle(connection)
        return True

    def show_refusal(message, change):
        if page.get_mapped():
            heading = "Couldn't change Rebis posture" if change else "Couldn't read Rebis status"
            dialog = Adw.AlertDialog(heading=heading, body=message)
            dialog.add_response("close", "Close")
            dialog.set_default_response("close")
            dialog.set_close_response("close")
            dialog.present(page)

    def request(change=False):
        nonlocal busy
        if busy or (change and not available):
            return
        busy = True
        refresh.set_sensitive(False)
        toggle.set_sensitive(False)

        def finished(reply, error):
            nonlocal available, busy
            reply = reply or {}
            signal = _common._refusal_signal(reply)
            ok = error is None and _common._receipt_ok(reply)
            if ok and show(reply.get("final"), transition=change):
                available = True
            else:
                if ok:
                    signal = "rebis-output-invalid"
                if signal in PIN_REFUSALS:
                    message = "Reopen Settings and enter the appliance PIN, then try again."
                else:
                    fallback = ("Rebis did not confirm the change. Refresh to see the current posture."
                                if change else "Rebis status is unavailable on this device.")
                    message = _REFUSALS.get(signal, fallback)
                if change:
                    if signal == "rebis-tailscale-not-running":
                        if not show(reply.get("final")):
                            tailscale.set_subtitle("Not connected")
                    elif signal not in PIN_REFUSALS and reply.get("mutationPerformed") is not False:
                        available = False
                        posture.set_subtitle("Unknown — refresh to read")
                        tailscale.set_subtitle("Unknown")
                else:
                    available = False
                    posture.set_subtitle(message)
                    tailscale.set_subtitle("Unavailable")
                show_refusal(message, change)
            busy = False
            refresh.set_sensitive(True)
            toggle.set_sensitive(available)
            return False

        _common._background(GLib, lambda: _request(change), finished)

    refresh.connect("clicked", lambda _button: request())
    toggle.connect("clicked", lambda _button: request(change=True))
    request()
    return page
