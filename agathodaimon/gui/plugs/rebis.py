"""HomeTV posture and Tailscale controls through the Settings attendance."""
from __future__ import annotations

import json
import re

from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.carapace import normalize_profile

from . import _common
from ._attendance import ATTENDANCE_REFUSALS, GATE


def _is_hometv():
    try:
        profile = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(profile, dict) and normalize_profile(profile.get("profile")) == "hometv"


PLUG = ({"id": "rebis", "title": "Decorum", "icon": "security-high-symbolic", "order": 46, "parent": None}
        if _is_hometv() else None)

_STATUS = "/api/v1/network/rebis/status"
_TOGGLE = "/api/v1/network/rebis/toggle"
_TAILSCALE_STATUS = "/api/v1/network/tailscaled/status-the-tailscale-backend-state-live-tailnet-and-declared-tailnet"
_UP = "/api/v1/network/tailscaled/on-the-tailscaled-link-and-offer-the-home-network-route"
_DOWN = "/api/v1/network/tailscaled/off-the-tailscaled-link"
_AUTHKEY = "/api/v1/network/tailscaled/connect-the-tailscaled-link-to-the-tailnet-with-an-auth-key-read-from-stdin"
_POSTURES = {
    "open-home": ("Privatus", "Connects to the internet directly from your home network."),
    "armored-wild": ("Publicus", "All traffic goes through your private Tailscale network. If that drops, nothing leaks out."),
}
_CONNECTIONS = {"connected": "Connected", "needs-login": "Needs sign-in", "disconnected": "Off"}
_REFUSALS = {
    "rebis-binary-missing": "Network protection is not installed on this device. Run a system update or contact support to restore it.",
    "rebis-tailscale-not-running": "Tailscale is not connected. Choose Connect in the Tailscale section below, then try again.",
    "exousia-pin-not-yet-provisioned": "Set up the appliance PIN in Settings, then try again.",
    "tailscale-authkey-pattern-refused": "That key does not look like a valid Tailscale auth key. Check the key and try again.",
}


def _request(path, payload):
    return _common._settings_request(path, payload, timeout=45 if path in (_UP, _DOWN, _AUTHKEY) else 30)


def _final_receipt(reply):
    receipt = reply.get("final_receipt")
    if isinstance(receipt, dict) and "posture" in receipt:
        return receipt
    final = reply.get("final")
    return final if isinstance(final, dict) else None


def build_widget():
    if PLUG is None:
        raise RuntimeError("Rebis Settings is only available on HomeTV")

    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk

    page = _common._page(Adw, PLUG)
    posture_group = _common._group(Adw, page, "Network")
    direct_row = Adw.ActionRow(title=_POSTURES["open-home"][0], subtitle=_POSTURES["open-home"][1])
    sealed_row = Adw.ActionRow(title=_POSTURES["armored-wild"][0], subtitle=_POSTURES["armored-wild"][1])
    direct = Gtk.Button(label="Select", valign=Gtk.Align.CENTER)
    sealed = Gtk.Button(label="Select", valign=Gtk.Align.CENTER)
    direct_row.add_suffix(direct)
    sealed_row.add_suffix(sealed)
    refresh = Gtk.Button(label="Refresh", valign=Gtk.Align.CENTER)
    posture_group.set_header_suffix(refresh)
    for row in (direct_row, sealed_row):
        posture_group.add(row)

    tailscale_group = _common._group(Adw, page, "Tailscale")
    connection = Adw.ActionRow(title="Status", subtitle="Reading…")
    tailnet = Adw.ActionRow(title="Network name", use_markup=False, visible=False)
    ip = Adw.ActionRow(title="Private address", use_markup=False, visible=False)
    login = Adw.ActionRow(title="Sign-in link", use_markup=False, subtitle_selectable=True, visible=False)
    open_url = Gtk.Button(label="Open in Browser", valign=Gtk.Align.CENTER, sensitive=False)
    copy_url = Gtk.Button(label="Copy URL", valign=Gtk.Align.CENTER, sensitive=False)
    login.add_suffix(open_url)
    login.add_suffix(copy_url)
    tailscale_actions = Adw.ActionRow(title="")
    connect = Gtk.Button(label="Connect", valign=Gtk.Align.CENTER)
    disconnect = Gtk.Button(label="Disconnect", valign=Gtk.Align.CENTER)
    authkey = Gtk.Button(label="Enter sign-in key…", valign=Gtk.Align.CENTER)
    reauth = Adw.ExpanderRow(title="Sign in again", visible=False, expanded=False)
    reauth_row = Adw.ActionRow(title="Sign-in key")
    reauth_key = Gtk.Button(label="Enter sign-in key…", valign=Gtk.Align.CENTER)
    reauth_row.add_suffix(reauth_key)
    reauth.add_row(reauth_row)
    for button in (connect, disconnect, authkey):
        tailscale_actions.add_suffix(button)
    for row in (connection, tailnet, ip, login, tailscale_actions, reauth):
        tailscale_group.add(row)

    pending = 0
    refresh_queued = False
    pending_target = None
    current = None
    tail_state = None
    current_url = None
    copy_timer = None

    def controls():
        for target, button in (("open-home", direct), ("armored-wild", sealed)):
            button.set_label("Switching…" if pending_target == target else "Active" if current == target else "Select")
        can_switch = not pending and current is not None
        direct.set_sensitive(can_switch and current != "open-home")
        sealed.set_sensitive(can_switch and current != "armored-wild" and tail_state == "connected")
        sign_in_hint = ("Sign in to Tailscale below before enabling Publicus"
                        if tail_state != "connected" and current != "armored-wild" else None)
        sealed.set_tooltip_text(sign_in_hint)
        # The row also receives hover when GTK skips the insensitive button.
        sealed_row.set_tooltip_text(sign_in_hint)
        refresh.set_sensitive(not pending)
        connect.set_sensitive(not pending and tail_state != "connected")
        connect.set_visible(tail_state != "connected")
        connect.set_label("Sign in" if tail_state == "needs-login" else "Connect")
        disconnect.set_sensitive(not pending and tail_state == "connected")
        disconnect.set_visible(tail_state == "connected")
        authkey.set_sensitive(not pending)
        reauth_key.set_sensitive(not pending)
        authkey.set_visible(tail_state != "connected")
        reauth.set_visible(tail_state == "connected")
        if tail_state != "connected":
            reauth.set_expanded(False)
        open_url.set_sensitive(not pending and bool(current_url))
        copy_url.set_sensitive(not pending and bool(current_url))

    def alert(heading, signal, fallback):
        if not page.get_mapped():
            return
        message = _REFUSALS.get(signal, fallback)
        dialog = Adw.AlertDialog(heading=heading, body=message)
        dialog.add_response("close", "Close")
        dialog.set_default_response("close")
        dialog.set_close_response("close")
        dialog.present(page)

    def ask(path, done, payload=None):
        nonlocal pending
        pending += 1
        controls()

        def finished(reply, error):
            nonlocal pending, refresh_queued
            pending -= 1
            try:
                done(reply or {}, error is None and _common._receipt_ok(reply or {}))
            finally:
                controls()
                if not pending and refresh_queued:
                    refresh_queued = False
                    if page.get_mapped():
                        reload()
            return False

        def work():
            stale_attendance = GATE.attendance
            reply = _request(path, payload or {})
            if (path not in (_STATUS, _TAILSCALE_STATUS) and not _common._receipt_ok(reply)
                    and _common._refusal_signal(reply) in ATTENDANCE_REFUSALS
                    and GATE.reopen_inline(page, stale_attendance=stale_attendance)):
                reply = _request(path, payload or {})
            return reply

        _common._background(GLib, work, finished)

    def show_posture(final):
        nonlocal current
        name = final.get("posture") if isinstance(final, dict) else None
        if not isinstance(name, str) or name not in _POSTURES:
            return False
        current = name
        posture_group.set_description("")
        return True

    def clear_posture():
        nonlocal current
        current = None
        posture_group.set_description("Couldn't read the current network mode. Choose Refresh to try again.")

    def posture_read(reply, ok):
        final = _final_receipt(reply)
        if not ok or not show_posture(final):
            clear_posture()
            return

    def posture_changed(reply, ok):
        if ok and show_posture(_final_receipt(reply)):
            return
        signal = _common._refusal_signal(reply)
        if reply.get("mutation_performed") is False:
            show_posture(_final_receipt(reply))
        elif signal not in ATTENDANCE_REFUSALS:
            clear_posture()
        alert("Couldn't change network mode", signal,
              "This device did not confirm the switch to the new network mode. Choose Refresh to check which mode is active, then try again.")

    def show_connection(state, message, details=None, login_url=None):
        nonlocal tail_state, current_url
        tail_state = state
        current_url = (login_url if isinstance(login_url, str) and
                       re.fullmatch(r"https://login\.tailscale\.com/[^\s\"'<>]+", login_url) else None)
        connection.set_subtitle(message)
        details = details or {}
        for row, value, visible, missing in (
            (tailnet, details.get("tailnet"), state == "connected", "Not reported"),
            (ip, details.get("ip"), state == "connected", "Not reported"),
        ):
            row.set_subtitle((value if isinstance(value, str) and value else missing) if visible else "")
            row.set_visible(visible)
        login.set_subtitle(current_url or "")
        login.set_visible(bool(current_url))
        controls()

    def launched(_source, result):
        try:
            Gio.AppInfo.launch_default_for_uri_finish(result)
        except GLib.Error:
            alert("Couldn't open browser", None, "Open the sign-in link on another device.")

    def open_login(_button):
        if current_url:
            Gio.AppInfo.launch_default_for_uri_async(current_url, open_url.get_display().get_app_launch_context(), None, launched)

    def copy_login(button):
        nonlocal copy_timer
        if current_url:
            button.get_display().get_clipboard().set(current_url)
            button.set_label("Copied")
            if copy_timer is not None:
                GLib.source_remove(copy_timer)
            def restore():
                nonlocal copy_timer
                copy_timer = None
                button.set_label("Copy URL")
                return False
            copy_timer = GLib.timeout_add(2000, restore)

    def show_tailscale(reply):
        final = reply.get("final_receipt", reply.get("final"))
        state = final.get("status") if isinstance(final, dict) else None
        if not isinstance(state, str) or state not in _CONNECTIONS:
            return False
        show_connection(state, _CONNECTIONS[state], final, final.get("loginUrl") or reply.get("loginUrl"))
        return True

    def tailscale_read(reply, ok):
        if not ok or not show_tailscale(reply):
            show_connection(None, "Tailscale status is unavailable. Tap Refresh.")

    def tailscale_action(path, heading, payload=None):
        if pending:
            return

        def done(reply, ok):
            observed = show_tailscale(reply)
            if ok and observed:
                return
            if not observed and reply.get("mutation_performed") is not False:
                show_connection(None, "Unknown — tap Refresh")
            alert(heading, _common._refusal_signal(reply),
                  "Tailscale did not confirm the action. Tap Refresh to see the current connection.")

        ask(path, done, payload)

    def set_key(_button):
        if pending:
            return
        entry = Gtk.PasswordEntry(placeholder_text="tskey-...", enable_undo=False, show_peek_icon=False)
        dialog = Adw.AlertDialog(heading="Enter Tailscale sign-in key", extra_child=entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("set", "Save key")
        dialog.set_response_appearance("set", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_response_enabled("set", False)
        dialog.set_default_response("set")
        dialog.set_close_response("cancel")
        def on_key_changed(field):
            dialog.set_response_enabled("set", bool(field.get_text().strip()))

        changed = entry.connect("changed", on_key_changed)

        def response(_dialog, result):
            key = entry.get_text().strip() if result == "set" else ""
            entry.disconnect(changed)
            entry.set_text("")
            if key:
                reauth.set_expanded(False)
                tailscale_action(_AUTHKEY, "Couldn't save the Tailscale sign-in key", {"key": key})

        def submit(_entry):
            if dialog.get_response_enabled("set"):
                dialog.activate_default()

        dialog.connect("response", response)
        entry.connect("activate", submit)
        dialog.present(page)
        entry.grab_focus()

    def reload(_button=None):
        if not pending:
            ask(_STATUS, posture_read)
            ask(_TAILSCALE_STATUS, tailscale_read)

    def on_map(_page):
        nonlocal refresh_queued
        if pending:
            refresh_queued = True
        else:
            reload()

    def change(_button, target):
        nonlocal pending_target
        if not pending and current is not None and target != current:
            pending_target = target
            def done(reply, ok):
                nonlocal pending_target
                pending_target = None
                posture_changed(reply, ok)
            ask(_TOGGLE, done, {"posture": target})

    refresh.connect("clicked", reload)
    direct.connect("clicked", change, "open-home")
    sealed.connect("clicked", change, "armored-wild")
    connect.connect("clicked", lambda _button: tailscale_action(_UP, "Couldn't connect Tailscale"))
    disconnect.connect("clicked", lambda _button: tailscale_action(_DOWN, "Couldn't disconnect Tailscale"))
    authkey.connect("clicked", set_key)
    reauth_key.connect("clicked", set_key)
    open_url.connect("clicked", open_login)
    copy_url.connect("clicked", copy_login)
    page.connect("map", on_map)
    return page
