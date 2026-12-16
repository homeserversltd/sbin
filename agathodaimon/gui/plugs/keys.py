"""Manage user keys without reading values, and change the admin password locally."""
from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from functools import partial
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from typing import Any, Callable
from urllib.parse import urlsplit

from . import _common
from ._attendance import GATE, PIN_REFUSALS

PLUG_ID = "keys"
TITLE = "Keys"
ICON = "dialog-password-symbolic"
ORDER = 48
PARENT = None
PLUG = {"id": PLUG_ID, "title": TITLE, "icon": ICON, "order": ORDER, "parent": PARENT}

_LIST = "/api/v1/storage/keyman-vault/list-the-user-managed-keys-in-the-secrets-register"
_PUT = "/api/v1/storage/keyman-vault/set-a-named-value-into-the-keyman-vault-with-an-optional-about-note"
_DELETE = "/api/v1/storage/keyman-vault/delete-a-user-managed-key-from-the-keyman-vault-and-secrets-register"
ADMIN_PASSWORD_DOOR = "/api/v1/storage/keyman-vault/set-the-keyman-admin-password-from-an-old-password-to-a-new-password"
VAULT_AUTO_UNLOCK_DOOR = "/api/v1/storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off"
_ADMIN_PASSWORD_TIMEOUT = 310  # The door has a 300-second deadline.
_ADMIN_PASSWORD_UNCONFIRMED = "Could not confirm the admin password update."
_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
_ABOUT_MAX = 200
_SAVE_UNCONFIRMED = "Could not confirm the save."
_DELETE_UNCONFIRMED = "Could not confirm the deletion."
_ATTENDANCE_NEEDED = "Close and reopen Settings to enter your PIN."


def _post(path: str, payload: dict[str, Any], timeout: int) -> tuple[bool, dict[str, Any]]:
    # Use the shell's endpoint and attendance, but never follow a redirect
    # or send either a value or an attendance header through a proxy.
    try:
        url = urlsplit(_common.CADUCEUS_URL)
        host = "127.0.0.1" if url.hostname == "localhost" else url.hostname
        if (url.scheme not in ("http", "https") or host is None
                or not ipaddress.ip_address(host).is_loopback or url.username is not None
                or url.path not in ("", "/") or url.query or url.fragment):
            return False, {}
        connect = HTTPSConnection if url.scheme == "https" else HTTPConnection
        connection = connect(host, url.port, timeout=timeout)
        try:
            connection.request("POST", path, json.dumps(payload).encode("utf-8"),
                               {"Content-Type": "application/json", **GATE.headers()})
            with connection.getresponse() as response:
                ok = 200 <= response.status < 300
                receipt = json.loads(response.read(256 * 1024))
        finally:
            connection.close()
    except (OSError, HTTPException, ValueError, RecursionError):
        return False, {}
    return ok, receipt if isinstance(receipt, dict) else {}


def read_vault_auto_unlock() -> tuple[bool, bool] | None:
    """Read only an explicit gate posture; an unavailable field is unknown."""
    try:
        gate = _common._read_gate_status()
    except (RuntimeError, OSError, ValueError):
        return None
    vault = gate.get("vault") if isinstance(gate, dict) and gate.get("ok") is True else None
    if not isinstance(vault, dict):
        return None
    mounted, enabled = vault.get("mounted"), vault.get("auto_decrypt_enabled")
    if not isinstance(mounted, bool) or not isinstance(enabled, bool):
        return None
    return mounted, enabled


def set_vault_auto_unlock(enabled: bool, passphrase: str | None = None) -> tuple[bool, str]:
    """Return fixed, public-safe text, never the authority's raw reply."""
    payload: dict[str, Any] = {"enabled": enabled}
    if not enabled:
        payload["passphrase"] = passphrase if passphrase is not None else ""
    try:
        ok, receipt = _post(VAULT_AUTO_UNLOCK_DOOR, payload, 35)
        signal = _common._refusal_signal(receipt)
        messages = {
            "vault-auto-decrypt-passphrase-required": "Enter your current vault password.",
            "vault-auto-decrypt-passphrase-invalid": "The current vault password was not accepted.",
            "vault-must-be-mounted": "Unlock the vault before changing auto-unlock.",
        }
        if signal in PIN_REFUSALS:
            return False, _ATTENDANCE_NEEDED
        if signal in messages:
            return False, messages[signal]
        if (ok and _common._receipt_ok(receipt) and not signal
                and receipt.get("success") is not False
                and receipt.get("auto_decrypt_enabled") is enabled
                and receipt.get("auto_unlock") is enabled):
            return True, "Auto-unlock enabled." if enabled else "Manual unlock required on boot."
        return False, "Could not confirm the auto-unlock change."
    finally:
        payload.clear()
        passphrase = None


def _about_valid(about: str) -> bool:
    return (len(about) <= _ABOUT_MAX
            and all(unicodedata.category(char) not in ("Cc", "Cs") for char in about))


def list_keys() -> list[tuple[str, str]] | None:
    ok, receipt = _post(_LIST, {}, 35)
    entries = receipt.get("entries")
    if not ok or not _common._receipt_ok(receipt) or _common._refusal_signal(receipt) or not isinstance(entries, list):
        return None
    keys = []
    for entry in entries:
        # The list's metadata projection omits builtin. If supplied, it
        # must be literally false, not null, zero, or another falsey value.
        if not isinstance(entry, dict) or entry.get("builtin", False) is not False:
            continue
        name, about = entry.get("name"), entry.get("about")
        if isinstance(name, str) and _NAME.fullmatch(name):
            keys.append((name, about if isinstance(about, str) and _about_valid(about) else ""))
    return keys


def _put_error(name: str, about: str, value: str) -> str:
    if not value:
        return "Enter a value."
    if value in name or value in about:
        return "Keep the value out of Name and About."
    if not _NAME.fullmatch(name):
        return "Use 1–64 letters (A–Z), digits, or underscores for Name."
    if not _about_valid(about):
        return "Use up to 200 characters of plain text for About."
    return ""


def _change(path: str, payload: dict[str, Any], timeout: int, success: str, failure: str) -> str:
    ok, receipt = _post(path, payload, timeout)
    signal = _common._refusal_signal(receipt)
    if signal in PIN_REFUSALS:
        return _ATTENDANCE_NEEDED
    return success if ok and _common._receipt_ok(receipt) and not signal else failure


def put_key(name: str, about: str, value: str) -> str:
    error = _put_error(name, about, value)
    if error:
        return error
    return _change(_PUT, {"name": name, "about": about or None, "value": value},
                   75, "Key saved.", _SAVE_UNCONFIRMED)


def delete_key(name: str) -> str:
    if not _NAME.fullmatch(name):
        return _DELETE_UNCONFIRMED
    return _change(_DELETE, {"name": name}, 65, "Key deleted.", _DELETE_UNCONFIRMED)


def submit_admin_password(old_pw: str, new_pw: str,
                          confirm_pin: Callable[[], str | None] | None = None) -> dict[str, Any]:
    """Ask the door from a worker; project only fixed UI text from its reply."""
    payload: dict[str, Any] = {"old_password": old_pw, "new_password": new_pw}
    pin = None
    try:
        ok, receipt = _post(ADMIN_PASSWORD_DOOR, payload, _ADMIN_PASSWORD_TIMEOUT)
        if _common._refusal_signal(receipt) in PIN_REFUSALS:
            # Retry only a PIN refusal, never an unconfirmed write.
            del receipt
            pin = confirm_pin() if confirm_pin is not None else None
            if not pin:
                return {"ok": False, "message": "Appliance PIN was not confirmed. Password not updated."}
            payload["flags"] = {"exousia": {"pin": pin}}
            ok, receipt = _post(ADMIN_PASSWORD_DOOR, payload, _ADMIN_PASSWORD_TIMEOUT)

        signal = _common._refusal_signal(receipt)
        if signal in PIN_REFUSALS:
            message = "The device did not accept the appliance PIN."
        elif ok and _common._receipt_ok(receipt) and not signal and receipt.get("converged") is not False:
            changed = receipt.get("changed") is True
            return {"ok": True, "changed": changed, "message": (
                "Admin password updated." if changed else "The device did not report a password change."
            )}
        elif receipt.get("ok") is False:
            message = "The device refused the admin password update."
        else:
            message = _ADMIN_PASSWORD_UNCONFIRMED
        return {"ok": False, "message": message}
    finally:
        payload.clear()
        old_pw = new_pw = ""
        pin = None


def _password_row(Adw: Any, Gtk: Any, title: str) -> Any:
    row = Adw.PasswordEntryRow(title=title)
    entry = row.get_delegate()
    # Adwaita supplies a reveal button and a reveal menu item by default.
    # Nothing in this row should let the value be shown or restored by Undo.
    for button in _common._children_of_type(row, Gtk.Button):
        button.set_visible(False)
    entry.set_extra_menu(None)
    entry.action_set_enabled("misc.toggle-visibility", False)
    entry.set_enable_undo(False)
    return row


def _password_error(old_pw: str, new_pw: str, confirmation: str) -> str:
    if not old_pw.strip() or not new_pw.strip() or not confirmation.strip():
        return "Fill in all three password fields."
    if new_pw != confirmation:
        return "The new passwords do not match."
    return ""


def _add_admin_password_group(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> None:
    group = _common._group(Adw, page, "Admin Password")
    group.set_description("Update the owner account password and the system encryption vault.")
    row = Adw.ActionRow(title="Change Admin Password", use_markup=False, selectable=False)
    change = Gtk.Button(label="Change…", valign=Gtk.Align.CENTER)
    row.add_suffix(change)
    row.set_activatable_widget(change)
    group.add(row)
    active_dialog = None

    def confirm_admin_pin() -> str | None:
        return GATE.pin_confirm(page, "Enter your PIN to change the admin password.")

    def open_dialog(_button: Any) -> None:
        nonlocal active_dialog
        if active_dialog is not None or not change.get_sensitive() or not page.get_mapped():
            return

        dialog = Adw.Dialog(title="Change Admin Password", content_width=480)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False))
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=12,
                          margin_bottom=18, margin_start=18, margin_end=18)
        toolbar.set_content(content)
        dialog.set_child(toolbar)
        content.append(Gtk.Label(xalign=0, wrap=True, label=(
            "This updates the owner account password (including SSH and sudo when enabled) "
            "and the system vault. If you lose the password, you will need physical access "
            "with the factory access key (FAK) or root password."
        )))
        fields = Adw.PreferencesGroup()
        current, new, confirm = entries = tuple(_password_row(Adw, Gtk, title) for title in (
            "Current Admin Password", "New Admin Password", "Confirm New Password",
        ))
        for entry in entries:
            fields.add(entry)
        content.append(fields)
        feedback = Gtk.Label(xalign=0, wrap=True)
        content.append(feedback)
        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel, update = Gtk.Button(label="Cancel"), Gtk.Button(label="Update Password")
        update.add_css_class("suggested-action")
        buttons.append(cancel)
        buttons.append(update)
        content.append(buttons)

        def validate(_entry: Any = None) -> None:
            error = _password_error(current.get_text(), new.get_text(), confirm.get_text())
            feedback.set_text(error or "The new passwords match.")
            update.set_sensitive(not error)

        def clear_entries(_dialog: Any = None) -> None:
            for entry in entries:
                entry.set_text("")

        def closed(_dialog: Any) -> None:
            nonlocal active_dialog
            clear_entries()
            active_dialog = None

        def finished(result: dict[str, Any] | None, _error: str | None) -> bool:
            try:
                row.set_subtitle(result["message"] if result is not None else _ADMIN_PASSWORD_UNCONFIRMED)
            finally:
                clear_entries()
                change.set_sensitive(True)
            return False

        def submit(_widget: Any) -> None:
            if active_dialog is not dialog or not update.get_sensitive():
                return
            try:
                old_pw, new_pw, confirmation = (entry.get_text() for entry in entries)
                clear_entries()
                if _password_error(old_pw, new_pw, confirmation):
                    return
                change.set_sensitive(False)
                row.set_subtitle("Updating admin password…")
                dialog.close()
                _common._background(
                    GLib, partial(submit_admin_password, old_pw, new_pw, confirm_admin_pin), finished,
                )
            finally:
                old_pw = new_pw = confirmation = ""
                clear_entries()

        for entry in entries:
            entry.connect("changed", validate)
        cancel.connect("clicked", lambda _button: dialog.close())
        update.connect("clicked", submit)
        confirm.connect("entry-activated", submit)
        dialog.connect("closed", closed)
        dialog.connect("unmap", clear_entries)
        validate()
        active_dialog = dialog
        dialog.present(page)
        current.get_delegate().grab_focus()

    def page_unmapped(_page: Any) -> None:
        if active_dialog is not None:
            active_dialog.close()

    change.connect("clicked", open_dialog)
    page.connect("unmap", page_unmapped)


def _add_vault_auto_unlock_group(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> Callable[[], None]:
    group = _common._group(Adw, page, "Vault Auto-Unlock")
    row = Adw.SwitchRow(title="Auto-unlock vault on boot", use_markup=False,
                        subtitle="Reading vault status…", sensitive=False)
    group.add(row)
    syncing = busy = False
    generation = 0
    known: bool | None = None
    active_dialog = None

    def sync(value: bool) -> None:
        nonlocal syncing
        syncing = True
        try:
            row.set_active(value)
        finally:
            syncing = False

    def refresh() -> None:
        nonlocal generation
        if busy or active_dialog is not None:
            return
        generation += 1
        current = generation
        row.set_sensitive(False)
        row.set_subtitle("Reading vault status…")

        def loaded(posture: tuple[bool, bool] | None, _error: str | None) -> bool:
            nonlocal known
            if current != generation or busy or active_dialog is not None:
                return False
            if posture is None:
                known = None
                row.set_subtitle("Vault status unavailable; auto-unlock state is unknown.")
                row.set_sensitive(False)
            else:
                mounted, known = posture
                sync(known)
                row.set_sensitive(mounted)
                row.set_subtitle("" if mounted else "Unlock the vault before changing auto-unlock.")
            return False

        _common._background(GLib, read_vault_auto_unlock, loaded)

    def change(enabled: bool, password: str | None = None) -> None:
        nonlocal busy, generation
        generation += 1
        busy = True
        row.set_sensitive(False)
        row.set_subtitle("Updating auto-unlock…")

        def finished(result: tuple[bool, str] | None, _error: str | None) -> bool:
            nonlocal busy, known
            busy = False
            ok, message = result if result is not None else (False, "Could not confirm the auto-unlock change.")
            if ok:
                known = enabled
            if known is not None:
                sync(known)
            row.set_subtitle(message)
            row.set_sensitive(known is not None)
            return False

        _common._background(GLib, partial(set_vault_auto_unlock, enabled, password), finished)

    def toggled(_row: Any, _param: Any) -> None:
        nonlocal active_dialog
        if syncing:
            return
        if busy or known is None or active_dialog is not None or not row.is_sensitive():
            if known is not None:
                sync(known)
            return
        enabled = row.get_active()
        if enabled == known:
            return
        if enabled:
            change(True)
            return
        sync(True)
        dialog = Adw.AlertDialog(heading="Require manual vault unlock?",
                                 body="Enter your current vault password to require manual unlock on boot")
        entry = Gtk.PasswordEntry(hexpand=True, show_peek_icon=False,
                                  placeholder_text="Current vault password")
        entry.set_extra_menu(None)
        entry.set_enable_undo(False)
        entry.action_set_enabled("misc.toggle-visibility", False)
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", "Require manual unlock")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        active_dialog = dialog

        def responded(_dialog: Any, response: str) -> None:
            nonlocal active_dialog
            password = entry.get_text() if response == "confirm" else ""
            entry.set_text("")
            active_dialog = None
            if response == "confirm" and page.get_mapped():
                change(False, password)
            password = ""

        dialog.connect("response", responded)
        dialog.connect("unmap", lambda _dialog: entry.set_text(""))
        dialog.present(page)
        entry.grab_focus()

    def unmapped(_page: Any) -> None:
        if active_dialog is not None:
            active_dialog.close()

    row.connect("notify::active", toggled)
    page.connect("unmap", unmapped)
    return refresh


def build_widget() -> Any:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _common._page(Adw, PLUG)
    listing = _common._group(Adw, page, "Your keys")
    editor = _common._group(Adw, page, "Add or replace a key")
    notice = Adw.ActionRow(use_markup=False, activatable=False, selectable=False)
    retry = Gtk.Button(label="Retry", valign=Gtk.Align.CENTER, visible=False)
    notice.add_suffix(retry)
    listing.add(notice)
    rows: list[Any] = []
    busy = False

    name_row = Adw.EntryRow(title="Name")
    about_row = Adw.EntryRow(title="About")
    # A submit can scrub these fields if the value was accidentally pasted
    # into them. Do not let Undo restore what was scrubbed.
    for entry in (name_row, about_row):
        entry.get_delegate().set_enable_undo(False)
    value_row = _password_row(Adw, Gtk, "Value")
    value_entry = value_row.get_delegate()
    save = Gtk.Button(label="Save", valign=Gtk.Align.CENTER)
    save.add_css_class("suggested-action")
    value_row.add_suffix(save)
    status = Adw.ActionRow(visible=False, use_markup=False, activatable=False, selectable=False)
    for row in (name_row, about_row, value_row, status):
        editor.add(row)
    _add_admin_password_group(Adw, GLib, Gtk, page)
    refresh_vault = _add_vault_auto_unlock_group(Adw, GLib, Gtk, page)

    def show_status(message: str) -> None:
        status.set_title(message)
        status.set_visible(bool(message))

    def set_busy(active: bool) -> None:
        nonlocal busy
        busy = active
        save.set_sensitive(not active)
        for row in rows:
            row.set_sensitive(not active)
        for entry in (name_row, about_row, value_row):
            entry.set_editable(not active)

    def refresh() -> None:
        set_busy(True)
        notice.set_title("Loading keys…")
        notice.set_subtitle("")
        notice.set_visible(True)
        retry.set_visible(False)

        def listed(keys: list[tuple[str, str]] | None, _error: str | None) -> bool:
            for row in rows:
                listing.remove(row)
            rows.clear()
            if keys is None:
                notice.set_title("Could not load your keys.")
                retry.set_visible(True)
            elif not keys:
                notice.set_title("No keys yet")
                notice.set_subtitle("Add keys for your scripts.")
            else:
                notice.set_visible(False)
                for name, about in keys:
                    row = Adw.ActionRow(use_markup=False, selectable=False)
                    row.set_title(name)
                    row.set_subtitle(about)
                    replace = Gtk.Button(label="Replace", valign=Gtk.Align.CENTER)
                    delete = Gtk.Button(label="Delete", valign=Gtk.Align.CENTER)
                    replace.connect("clicked", replace_key, name, about)
                    delete.connect("clicked", confirm_delete, name)
                    row.add_suffix(replace)
                    row.add_suffix(delete)
                    listing.add(row)
                    rows.append(row)
            set_busy(False)
            return False

        _common._background(GLib, list_keys, listed)

    def change(work: Callable[[], str], pending: str, fallback: str) -> None:
        set_busy(True)
        show_status(pending)

        def finished(message: str | None, _error: str | None) -> bool:
            show_status(message or fallback)
            if page.get_mapped():
                refresh()
            else:
                set_busy(False)
            return False

        _common._background(GLib, work, finished)

    def submit(_widget: Any) -> None:
        if busy:
            return
        value = value_row.get_text()
        value_row.set_text("")
        name, about = name_row.get_text(), about_row.get_text()
        error = _put_error(name, about, value)
        if error:
            if value and value in name:
                name_row.set_text("")
            if value and value in about:
                about_row.set_text("")
            show_status(error)
            return
        change(lambda: put_key(name, about, value), "Saving…", _SAVE_UNCONFIRMED)

    def replace_key(_button: Any, name: str, about: str) -> None:
        if not busy:
            value_row.set_text("")
            name_row.set_text(name)
            about_row.set_text(about)
            show_status("")
            value_entry.grab_focus()

    def confirm_delete(_button: Any, name: str) -> None:
        if busy or not page.get_mapped():
            return
        dialog = Adw.AlertDialog(heading=f"Delete {name}?",
                                 body="Scripts will no longer be able to read this key.")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("delete", "Delete")
        dialog.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def responded(_dialog: Any, response: str) -> None:
            if response == "delete" and not busy and page.get_mapped():
                change(lambda: delete_key(name), "Deleting…", _DELETE_UNCONFIRMED)

        dialog.connect("response", responded)
        dialog.present(page)

    def reload_keys(_widget: Any) -> None:
        refresh_vault()
        if not busy:
            refresh()

    retry.connect("clicked", reload_keys)
    page.connect("map", reload_keys)
    page.connect("unmap", lambda _page: value_row.set_text(""))
    save.connect("clicked", submit)
    value_row.connect("entry-activated", submit)
    return page
