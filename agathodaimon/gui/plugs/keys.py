"""Manage write-only vault keys and change local device credentials."""
from __future__ import annotations

import json
import re
import unicodedata
from functools import partial
from http.client import HTTPException
from typing import Any, Callable

from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.carapace import normalize_profile

from . import _common, pin_lock, sudo_mode
from ._attendance import ATTENDANCE_REFUSALS, GATE
from agathodaimon._nidus.receipt_fields import nullable_signal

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
FLIP_BREAKER_DOOR = "/api/v1/storage/keyman-vault/evict-the-factory-skeleton-key-and-flip-the-ownership-breaker"
_CHANGE_APPLIANCE_PIN = "/api/v1/appliance/exousia-attendance/change-the-household-pin-under-the-current-exousia-attendance"
VAULT_AUTO_UNLOCK_DOOR = "/api/v1/storage/vault-unlock/set-vault-auto-unlock-posture-on-or-off"
_REBIS_STATUS = "/api/v1/network/rebis/status"
_ADMIN_PASSWORD_TIMEOUT = 310  # The door has a 300-second deadline.
_FLIP_BREAKER_TIMEOUT = 310  # The door has a 300-second deadline.
_ADMIN_PASSWORD_UNCONFIRMED = "Could not confirm the password change."
_FLIP_BREAKER_UNCONFIRMED = "Could not confirm that the ownership breaker was flipped."
_PIN_CHANGE_UNCONFIRMED = "Could not confirm the Appliance PIN change."
_OWNER_PASSWORD_DESCRIPTION = (
    "Changing your Owner Password updates your owner sign-in and sets or updates your personal vault unlock password. "
    "It keeps your physical Appliance Skeleton Key sticker working for vault recovery if it is still enabled. "
    "Your Appliance PIN stays separate."
)
_PIN_DESCRIPTION = "Confirms sensitive settings changes."
_AUTO_UNLOCK_DESCRIPTION = ("On: the vault opens automatically at startup. Off: after shutdown or restart, "
                            "it stays locked until you unlock it with your password.")
_AUTO_UNLOCK_UNCONFIRMED = "Could not confirm the auto-unlock change."
_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
_ABOUT_MAX = 200
_SAVE_UNCONFIRMED = "Could not confirm the save."
_DELETE_UNCONFIRMED = "Could not confirm the deletion."
_ATTENDANCE_NEEDED = "The Appliance PIN was not accepted. Nothing was changed."


def _post(path: str, payload: dict[str, Any], timeout: int) -> tuple[bool, dict[str, Any]]:
    # Use the shell's endpoint and attendance, but never follow a redirect
    # or send either a value or an attendance header through a proxy.
    try:
        connection = _common._local_connection(timeout=timeout)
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


def set_vault_auto_unlock(enabled: bool, passphrase: str | None = None, parent: Any = None) -> tuple[bool, str]:
    """Return fixed, public-safe text, never the authority's raw reply."""
    payload: dict[str, Any] = {"enabled": enabled}
    if not enabled:
        payload["passphrase"] = passphrase if passphrase is not None else ""
    try:
        ok, receipt = _post_attended(VAULT_AUTO_UNLOCK_DOOR, payload, 35, parent)
        signal = _common._refusal_signal(receipt)
        messages = {
            "vault-auto-decrypt-passphrase-required": "Enter your current vault password.",
            "vault-auto-decrypt-passphrase-invalid": "The current vault password was not accepted.",
            "vault-must-be-mounted": "Unlock the vault before changing auto-unlock.",
        }
        if signal in ATTENDANCE_REFUSALS:
            return False, _ATTENDANCE_NEEDED
        if signal in messages:
            return False, messages[signal]
        if (ok and _common._receipt_ok(receipt) and not signal
                and receipt.get("success") is not False
                and receipt.get("auto_decrypt_enabled") is enabled
                and receipt.get("auto_unlock") is enabled):
            return True, "Auto-unlock enabled." if enabled else "Manual unlock required on boot."
        return False, _AUTO_UNLOCK_UNCONFIRMED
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


def _post_attended(path: str, payload: dict[str, Any], timeout: int, parent: Any) -> tuple[bool, dict[str, Any]]:
    if path == _CHANGE_APPLIANCE_PIN:
        # This door takes the attendance target in its body. Renew inline with
        # the Current PIN already supplied, not a second prompt for that PIN.
        with GATE.lock:
            payload.update(documentId=GATE.document, documentIncarnation=GATE.document)
            if GATE.attendance:
                payload["attendance"] = GATE.attendance
                ok, receipt = _post(path, payload, timeout)
                if _common._refusal_signal(receipt) != "caduceus-attendance-not-current":
                    return ok, receipt
            try:
                GATE.open(payload["currentPin"])
            except RuntimeError as error:
                signal = "exousia-pin-wrong" if str(error) == "PIN not accepted" else "caduceus-attendance-unavailable"
                return False, {"first_missing_signal": nullable_signal(signal)}
            payload["attendance"] = GATE.attendance
            return _post(path, payload, timeout)

    stale_attendance = GATE.attendance
    ok, receipt = _post(path, payload, timeout)
    if not _common._receipt_ok(receipt) and _common._refusal_signal(receipt) in ATTENDANCE_REFUSALS:
        if parent is not None and GATE.reopen_inline(parent, stale_attendance=stale_attendance):
            return _post(path, payload, timeout)
    return ok, receipt


def _change(path: str, payload: dict[str, Any], timeout: int, success: str, failure: str, parent: Any = None) -> str:
    ok, receipt = _post_attended(path, payload, timeout, parent)
    signal = _common._refusal_signal(receipt)
    if signal in ATTENDANCE_REFUSALS:
        return _ATTENDANCE_NEEDED
    return success if ok and _common._receipt_ok(receipt) and not signal else failure


def put_key(name: str, about: str, value: str, parent: Any = None) -> str:
    error = _put_error(name, about, value)
    if error:
        return error
    return _change(_PUT, {"name": name, "about": about or None, "value": value},
                   75, "Key saved.", _SAVE_UNCONFIRMED, parent)


def delete_key(name: str, parent: Any = None) -> str:
    if not _NAME.fullmatch(name):
        return _DELETE_UNCONFIRMED
    return _change(_DELETE, {"name": name}, 65, "Key deleted.", _DELETE_UNCONFIRMED, parent)


def submit_admin_password(old_pw: str, new_pw: str, parent: Any = None) -> dict[str, Any]:
    """Ask the door from a worker; project only fixed UI text from its reply."""
    payload: dict[str, Any] = {"old_password": old_pw, "new_password": new_pw}
    try:
        ok, receipt = _post_attended(ADMIN_PASSWORD_DOOR, payload, _ADMIN_PASSWORD_TIMEOUT, parent)

        signal = _common._refusal_signal(receipt)
        if signal in ATTENDANCE_REFUSALS:
            message = "The device did not accept the Appliance PIN."
        elif ok and _common._receipt_ok(receipt) and not signal and receipt.get("converged") is not False:
            changed = receipt.get("changed") is True
            return {"ok": True, "changed": changed, "message": (
                "Owner password updated." if changed else "The device did not report a password change."
            )}
        elif receipt.get("ok") is False:
            message = "The device did not accept the password change."
        else:
            message = _ADMIN_PASSWORD_UNCONFIRMED
        return {"ok": False, "message": message}
    finally:
        payload.clear()
        old_pw = new_pw = ""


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


def _add_admin_password_row(Adw: Any, GLib: Any, Gtk: Any, page: Any, group: Any) -> None:
    row = Adw.ActionRow(title="Owner Password", subtitle=_OWNER_PASSWORD_DESCRIPTION,
                        use_markup=False, selectable=False)
    change = Gtk.Button(label="Change…", valign=Gtk.Align.CENTER)
    row.add_suffix(change)
    row.set_activatable_widget(change)
    group.add(row)
    active_dialog = None

    def open_dialog(_button: Any) -> None:
        nonlocal active_dialog
        if active_dialog is not None or not change.get_sensitive() or not page.get_mapped():
            return

        dialog, content = _form_dialog(Adw, Gtk, "Change Owner Password")
        fields = Adw.PreferencesGroup(title="Your new password", description=_OWNER_PASSWORD_DESCRIPTION)
        current, new, confirm = entries = tuple(_password_row(Adw, Gtk, title) for title in (
            "Current Password", "New Password", "Confirm New Password",
        ))
        for entry in entries:
            fields.add(entry)
        content.append(fields)
        feedback = Gtk.Label(xalign=0, wrap=True)
        content.append(feedback)
        update = _form_actions(Gtk, dialog, content, "Update Password")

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
                message = result["message"] if result is not None else _ADMIN_PASSWORD_UNCONFIRMED
                row.set_subtitle(f"{_OWNER_PASSWORD_DESCRIPTION}\n{message}")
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
                row.set_subtitle(f"{_OWNER_PASSWORD_DESCRIPTION}\nUpdating password…")
                dialog.close()
                _common._background(
                    GLib, partial(submit_admin_password, old_pw, new_pw, page), finished,
                )
            finally:
                old_pw = new_pw = confirmation = ""
                clear_entries()

        for entry in entries:
            entry.connect("changed", validate)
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


def _form_dialog(Adw: Any, Gtk: Any, title: str) -> tuple[Any, Any]:
    dialog = Adw.Dialog(title=title, content_width=480)
    toolbar = Adw.ToolbarView()
    toolbar.add_top_bar(Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False))
    content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=12,
                      margin_bottom=18, margin_start=18, margin_end=18)
    scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                 propagate_natural_height=True, child=content)
    toolbar.set_content(scroll)
    dialog.set_child(toolbar)
    return dialog, content


def _form_actions(Gtk: Any, dialog: Any, content: Any, label: str, *, destructive: bool = False) -> Any:
    buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
    cancel, save = Gtk.Button(label="Cancel"), Gtk.Button(label=label)
    save.add_css_class("destructive-action" if destructive else "suggested-action")
    cancel.connect("clicked", lambda _button: dialog.close())
    buttons.append(cancel)
    buttons.append(save)
    content.append(buttons)
    return save


def _breaker_ready(owner_password: str, confirmed: bool) -> bool:
    return confirmed is True and bool(owner_password.strip()) and "\0" not in owner_password


def _breaker_warning(profile: str | None) -> str:
    warning = (
        "Your physical Appliance Skeleton Key sticker will permanently stop working. "
        "HOMESERVER LLC cannot recover your device if you forget your Owner Password.\n\n"
        "If you use Backblaze disaster recovery, you must update your offline recovery credentials."
    )
    if profile == "homeserver":
        warning += (
            "\n\nIf web apps such as Forgejo, FileBrowser, or Calibre-Web still use the initial sticker password, "
            "change the password inside each app. This action does not change those app accounts."
        )
    return warning


def _submit_flip_breaker(owner_password: str, confirmed: bool, parent: Any) -> str:
    if not _breaker_ready(owner_password, confirmed):
        return "Enter your current Owner Password and confirm that the sticker will stop working."
    payload = {"owner_password": owner_password, "confirm_evict_factory_skeleton_key": True}
    try:
        ok, receipt = _post_attended(FLIP_BREAKER_DOOR, payload, _FLIP_BREAKER_TIMEOUT, parent)
        signal = _common._refusal_signal(receipt)
        if signal in ATTENDANCE_REFUSALS:
            return _ATTENDANCE_NEEDED
        if ok and _common._receipt_ok(receipt) and not signal and receipt.get("converged") is not False:
            return "Ownership breaker flipped on this device."
        return {
            "keyman-breaker-owner-password-matches-skeleton": (
                "Change your Owner Password to one different from the Appliance Skeleton Key sticker first."
            ),
            "keyman-breaker-slot2-not-verified": (
                "Change your Owner Password first to set a personal vault unlock password, then try again."
            ),
            "keyman-owner-password-invalid": "The current Owner Password was not accepted.",
            "keyman-breaker-vault-required": "Unlock your encrypted vault before flipping the breaker.",
        }.get(signal, _FLIP_BREAKER_UNCONFIRMED)
    finally:
        payload.clear()
        owner_password = ""


def _add_flip_breaker_group(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> None:
    group = _common._group(Adw, page, "Full Ownership")
    description = "Permanently remove the physical Appliance Skeleton Key sticker as a recovery option."
    row = Adw.ActionRow(title="Remove Factory Sticker Recovery", subtitle=description,
                        use_markup=False, selectable=False)
    launch = Gtk.Button(label="Flip the Breaker…", valign=Gtk.Align.CENTER)
    launch.add_css_class("destructive-action")
    row.add_suffix(launch)
    row.set_activatable_widget(launch)
    group.add(row)
    active_dialog = None

    def finished(message: str | None, _error: str | None) -> bool:
        row.set_subtitle(f"{description}\n{message or _FLIP_BREAKER_UNCONFIRMED}")
        launch.set_sensitive(True)
        return False

    def open_dialog(_button: Any) -> None:
        nonlocal active_dialog
        if active_dialog is not None or not launch.is_sensitive() or not page.get_mapped():
            return
        dialog, content = _form_dialog(Adw, Gtk, "Flip the Breaker")
        fields = Adw.PreferencesGroup(description=_breaker_warning(_read_profile()))
        password = _password_row(Adw, Gtk, "Current Owner Password")
        confirmation = Adw.SwitchRow(
            title="I understand my physical Appliance Skeleton Key sticker will permanently stop working",
            use_markup=False,
        )
        fields.add(password)
        fields.add(confirmation)
        content.append(fields)
        apply = _form_actions(Gtk, dialog, content, "Flip the Breaker", destructive=True)

        def validate(*_args: Any) -> None:
            apply.set_sensitive(_breaker_ready(password.get_text(), confirmation.get_active()))

        def clear_fields(_widget: Any = None) -> None:
            password.set_text("")
            confirmation.set_active(False)

        def closed(_dialog: Any) -> None:
            nonlocal active_dialog
            clear_fields()
            active_dialog = None

        def submit(_button: Any) -> None:
            if active_dialog is not dialog or not launch.is_sensitive() or not page.get_mapped():
                return
            owner_password, confirmed = password.get_text(), confirmation.get_active()
            try:
                if not _breaker_ready(owner_password, confirmed):
                    return
                clear_fields()
                launch.set_sensitive(False)
                row.set_subtitle(f"{description}\nFlipping the ownership breaker…")
                dialog.close()
                _common._background(GLib, partial(_submit_flip_breaker, owner_password, confirmed, page), finished)
            finally:
                owner_password = ""
                clear_fields()

        password.connect("changed", validate)
        confirmation.connect("notify::active", validate)
        apply.connect("clicked", submit)
        dialog.connect("unmap", clear_fields)
        dialog.connect("closed", closed)
        validate()
        active_dialog = dialog
        dialog.present(page)
        password.get_delegate().grab_focus()

    def page_unmapped(_page: Any) -> None:
        if active_dialog is not None:
            active_dialog.force_close()

    launch.connect("clicked", open_dialog)
    page.connect("unmap", page_unmapped)


def _submit_pin_change(payload: dict[str, Any], page: Any) -> str:
    try:
        ok, receipt = _post_attended(_CHANGE_APPLIANCE_PIN, payload, 30, page)
        signal = _common._refusal_signal(receipt)
        if ok and _common._receipt_ok(receipt) and not signal:
            return "Appliance PIN changed."
        if signal == "exousia-pin-wrong":
            return "The current Appliance PIN was not accepted."
        if signal == "exousia-config-unreadable":
            return "PIN settings could not be read on this device."
        return _PIN_CHANGE_UNCONFIRMED
    finally:
        payload.clear()


def _pin_error(current: str, new: str, confirm: str) -> str:
    if not current or not new or not confirm:
        return "Fill in all three PIN fields."
    if new != confirm:
        return "The new PINs do not match."
    if max(len(current.encode("utf-8")), len(new.encode("utf-8"))) > 512:
        return "The current or new PIN is too long."
    return ""


def _add_appliance_pin_group(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> None:
    group = _common._group(Adw, page, "Appliance PIN")
    description = "This PIN is separate from your vault and owner password."
    row = Adw.ActionRow(title="Change Appliance PIN", subtitle=description, use_markup=False, selectable=False)
    change = Gtk.Button(label="Change…", valign=Gtk.Align.CENTER)
    row.add_suffix(change)
    row.set_activatable_widget(change)
    group.add(row)
    active_dialog = None

    def open_dialog(_button: Any) -> None:
        nonlocal active_dialog
        if active_dialog is not None or not change.get_sensitive() or not page.get_mapped():
            return
        dialog, content = _form_dialog(Adw, Gtk, "Change Appliance PIN")
        fields = Adw.PreferencesGroup()
        current, new, confirm = entries = tuple(_password_row(Adw, Gtk, title) for title in (
            "Current PIN", "New PIN", "Confirm New PIN",
        ))
        for entry in entries:
            fields.add(entry)
        content.append(fields)
        feedback = Gtk.Label(xalign=0, wrap=True)
        content.append(feedback)
        save = _form_actions(Gtk, dialog, content, "Update PIN")

        def validate(_entry: Any = None) -> None:
            error = _pin_error(current.get_text(), new.get_text(), confirm.get_text())
            feedback.set_text(error)
            save.set_sensitive(not error)

        def clear_entries(_dialog: Any) -> None:
            for entry in entries:
                entry.set_text("")

        def closed(_dialog: Any) -> None:
            nonlocal active_dialog
            clear_entries(dialog)
            active_dialog = None

        def finished(message: str | None, _error: str | None) -> bool:
            row.set_subtitle(f"{description}\n{message or _PIN_CHANGE_UNCONFIRMED}")
            change.set_sensitive(True)
            return False

        def submit(_widget: Any) -> None:
            if active_dialog is not dialog or not page.get_mapped() or not save.get_sensitive():
                return
            payload = {"currentPin": current.get_text(), "newPin": new.get_text()}
            clear_entries(dialog)
            change.set_sensitive(False)
            row.set_subtitle(f"{description}\nUpdating Appliance PIN…")
            dialog.close()
            _common._background(GLib, partial(_submit_pin_change, payload, page), finished)

        for entry in entries:
            entry.connect("changed", validate)
        save.connect("clicked", submit)
        confirm.connect("entry-activated", submit)
        dialog.connect("unmap", clear_entries)
        dialog.connect("closed", closed)
        validate()
        active_dialog = dialog
        dialog.present(page)
        current.get_delegate().grab_focus()

    def page_unmapped(_page: Any) -> None:
        if active_dialog is not None:
            active_dialog.close()

    change.connect("clicked", open_dialog)
    page.connect("unmap", page_unmapped)


def _boot_recommendation(profile: str | None, posture: str | None) -> str:
    if profile == "homeserver":
        return ("For HomeServer, we strongly recommend keeping this off so your vault stays locked "
                "on an unattended server until you unlock it.")
    if profile == "hometv" and posture == "armored-wild":
        return ("Publicus, Decorum’s protected travel mode, is on. We recommend locking your vault "
                "on boot while you’re on the road.")
    if profile in ("homesi", "hometv"):
        return ("At home, we strongly recommend keeping this on for an easy startup. "
                "Turn it off when you’re on the road, especially when using Publicus, Decorum’s protected travel mode.")
    return ""


def _read_profile() -> str | None:
    try:
        data = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return normalize_profile(data.get("profile")) if isinstance(data, dict) else None


def _read_boot_context() -> tuple[str | None, str | None]:
    profile = _read_profile()
    if profile != "hometv":
        return profile, None

    ok, receipt = _post(_REBIS_STATUS, {}, 3)
    final = receipt.get("final_receipt", receipt.get("final"))
    if ok and _common._receipt_ok(receipt) and not _common._refusal_signal(receipt) and isinstance(final, dict):
        posture = final.get("posture")
        if posture in ("open-home", "armored-wild"):
            return profile, posture
    return profile, None


def _icon(Gtk: Any, name: str) -> Any:
    return Gtk.Image(icon_name=name, valign=Gtk.Align.CENTER)


def _add_vault_rows(Adw: Any, GLib: Any, Gtk: Any, page: Any, group: Any,
                    vault_loaded: Callable[[bool | None], None]) -> Callable[..., None]:
    status = Adw.ActionRow(title="Checking Vault Status…", use_markup=False, selectable=False)
    status_icon = _icon(Gtk, "drive-harddisk-symbolic")
    status.add_prefix(status_icon)
    retry = Gtk.Button(label="Retry", valign=Gtk.Align.CENTER, visible=False)
    status.add_suffix(retry)
    group.add(status)
    row = Adw.SwitchRow(title="Auto-unlock vault on boot", use_markup=False, sensitive=False)
    group.add(row)
    advisory = Adw.ActionRow(title="Travel reminder", use_markup=False, selectable=False, visible=False,
                             subtitle="With Publicus on, we recommend turning off auto-unlock before your next startup.")
    advisory.add_prefix(_icon(Gtk, "security-high-symbolic"))
    group.add(advisory)

    syncing = busy = checking = False
    gate_request = context_request = 0
    known: bool | None = None
    context: tuple[str | None, str | None] = (None, None)
    message = ""
    active_dialog = None

    def render_toggle() -> None:
        nonlocal syncing
        if known is not None:
            syncing = True
            try:
                row.set_active(known)
            finally:
                syncing = False
        row.set_subtitle("\n".join(filter(None, (message, _AUTO_UNLOCK_DESCRIPTION, _boot_recommendation(*context)))))
        advisory.set_visible(known is True and context == ("hometv", "armored-wild"))

    def refresh_gate(expected: bool | None = None) -> None:
        nonlocal gate_request, checking
        gate_request += 1
        current = gate_request
        checking = True
        retry.set_visible(False)
        row.set_sensitive(False)

        def loaded(posture: tuple[bool, bool] | None, _error: str | None) -> bool:
            nonlocal known, checking, message
            if current != gate_request:
                return False
            checking = False
            mounted, known = posture if posture is not None else (None, None)
            if expected is not None and known is not expected:
                message = _AUTO_UNLOCK_UNCONFIRMED
            if mounted is None:
                title, detail, icon = (
                    "Vault Status Unavailable", "We couldn’t read the vault status. Auto-unlock state is unknown.",
                    "dialog-question-symbolic",
                )
            elif mounted:
                title, detail, icon = (
                    "Vault Unlocked", "The encrypted storage on this device’s drive is open and ready to use.",
                    "changes-allow-symbolic",
                )
            else:
                title, detail, icon = (
                    "Vault Locked", "Unlock the vault before changing boot-unlock settings or keys.",
                    "changes-prevent-symbolic",
                )
            status.set_title(title)
            status.set_subtitle(detail)
            status_icon.set_from_icon_name(icon)
            retry.set_visible(mounted is None)
            row.set_sensitive(mounted is True and not busy)
            render_toggle()
            vault_loaded(mounted)
            return False

        _common._background(GLib, read_vault_auto_unlock, loaded)

    def refresh(_widget: Any) -> None:
        nonlocal context_request, context, message
        if not busy and active_dialog is None:
            status.set_title("Checking Vault Status…")
            status.set_subtitle("")
            status_icon.set_from_icon_name("drive-harddisk-symbolic")
            message = ""
            refresh_gate()
        context_request += 1
        current = context_request
        context = (None, None)
        render_toggle()

        def loaded(result: tuple[str | None, str | None] | None, _error: str | None) -> bool:
            nonlocal context
            if result is not None and current == context_request and page.get_mapped():
                context = result
                render_toggle()
            return False

        _common._background(GLib, _read_boot_context, loaded)

    def change(enabled: bool, password: str | None = None) -> None:
        nonlocal busy, message
        busy = True
        row.set_sensitive(False)
        message = "Updating auto-unlock…"
        render_toggle()

        def finished(result: tuple[bool, str] | None, _error: str | None) -> bool:
            nonlocal busy, message, known
            busy = False
            ok, message = result if result is not None else (False, _AUTO_UNLOCK_UNCONFIRMED)
            if ok:
                known = enabled
            render_toggle()
            refresh_gate(expected=enabled if ok else None)
            return False

        _common._background(GLib, partial(set_vault_auto_unlock, enabled, password, page), finished)

    def toggled(_row: Any, _param: Any) -> None:
        nonlocal active_dialog
        if syncing:
            return
        if busy or checking or known is None or active_dialog is not None or not row.is_sensitive():
            render_toggle()
            return
        enabled = row.get_active()
        if enabled == known:
            return
        if enabled:
            change(True)
            return
        render_toggle()
        dialog = Adw.AlertDialog(heading="Keep your vault locked at startup?", body=(
            "Enter your current vault password so we can make sure you won’t be locked out. "
            "The next time this device starts, the vault will stay locked until you unlock it with your password."
        ))
        entry = Gtk.PasswordEntry(hexpand=True, show_peek_icon=False, placeholder_text="Current vault password")
        entry.set_extra_menu(None)
        entry.set_enable_undo(False)
        entry.action_set_enabled("misc.toggle-visibility", False)
        dialog.set_extra_child(entry)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", "Turn Off Auto-Unlock")
        dialog.set_response_appearance("confirm", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.set_response_enabled("confirm", False)
        entry.connect("changed", lambda field: dialog.set_response_enabled("confirm", bool(field.get_text())))
        active_dialog = dialog

        def responded(_dialog: Any, response: str) -> None:
            nonlocal active_dialog
            password = entry.get_text() if response == "confirm" else ""
            entry.set_text("")
            active_dialog = None
            if password and page.get_mapped():
                change(False, password)

        dialog.connect("response", responded)
        # Adw.AlertDialog can unmap before emitting response in the same turn.
        # Clear in response, or on the next idle if it unmapped without a response.
        dialog.connect("unmap", lambda _dialog: GLib.idle_add(entry.set_text, ""))
        dialog.present(page)
        entry.grab_focus()

    def unmapped(_page: Any) -> None:
        if active_dialog is not None:
            active_dialog.get_extra_child().set_text("")
            active_dialog.close()

    row.connect("notify::active", toggled)
    retry.connect("clicked", refresh)
    page.connect("unmap", unmapped)
    render_toggle()
    return refresh


def _add_keyring(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> Callable[[bool | None], None]:
    group = _common._group(Adw, page, "Vault Keyring")
    group.set_description(
        "Save personal API tokens and credentials in your encrypted vault. You can use them by name in local scripts "
        "and automations, but you can’t view their values here after saving. Built-in device keys are managed for you."
    )
    add = Gtk.Button(label="Add Key…", valign=Gtk.Align.CENTER, sensitive=False)
    add.add_css_class("suggested-action")
    group.set_header_suffix(add)
    notice = Adw.ActionRow(title="Checking your vault…", use_markup=False, selectable=False)
    notice.add_prefix(_icon(Gtk, ICON))
    retry = Gtk.Button(label="Retry", valign=Gtk.Align.CENTER, visible=False)
    notice.add_suffix(retry)
    group.add(notice)
    feedback = Adw.ActionRow(use_markup=False, selectable=False, visible=False)
    group.add(feedback)

    rows: list[Any] = []
    names: set[str] = set()
    mounted: bool | None = None
    busy = ready = False
    list_request = 0
    active_dialog = None

    def controls() -> None:
        available = mounted is True and ready and not busy
        add.set_sensitive(available)
        for item in rows:
            item.set_sensitive(available)

    def message(text: str) -> None:
        feedback.set_title(text)
        feedback.set_visible(bool(text))

    def clear_rows() -> None:
        for item in rows:
            group.remove(item)
        rows.clear()
        names.clear()

    def refresh() -> None:
        nonlocal ready, list_request
        list_request += 1
        current = list_request
        ready = False
        controls()
        notice.set_visible(True)
        retry.set_visible(False)
        notice.set_subtitle("")
        if mounted is not True:
            clear_rows()
            notice.set_title("Unlock your vault to manage keys" if mounted is False else "Keyring unavailable")
            return
        notice.set_title("Loading keys…")

        def listed(keys: list[tuple[str, str]] | None, _error: str | None) -> bool:
            nonlocal ready
            if current != list_request:
                return False
            clear_rows()
            ready = keys is not None
            if keys is None:
                notice.set_title("Could not load your keys.")
                retry.set_visible(True)
            elif not keys:
                notice.set_title("No keys yet")
                notice.set_subtitle("Add API tokens, webhook secrets, or other credentials you use in automations.")
            else:
                notice.set_visible(False)
                for name, about in keys:
                    item = Adw.ActionRow(title=name, subtitle=about.strip() or "Stored in encrypted vault • Write-only",
                                         use_markup=False, selectable=False)
                    item.add_prefix(_icon(Gtk, ICON))
                    replace = Gtk.Button(label="Replace…", valign=Gtk.Align.CENTER)
                    delete = Gtk.Button(label="Delete", valign=Gtk.Align.CENTER)
                    delete.add_css_class("destructive-action")
                    replace.connect("clicked", edit_key, (name, about))
                    delete.connect("clicked", confirm_delete, name)
                    item.add_suffix(replace)
                    item.add_suffix(delete)
                    group.add(item)
                    rows.append(item)
                    names.add(name)
            controls()
            return False

        _common._background(GLib, list_keys, listed)

    def submit_change(work: Callable[[], str], pending: str, fallback: str) -> None:
        nonlocal busy
        busy = True
        controls()
        message(pending)

        def finished(result: str | None, _error: str | None) -> bool:
            nonlocal busy
            busy = False
            message(result or fallback)
            if page.get_mapped():
                refresh()
            return False

        _common._background(GLib, work, finished)

    def can_edit() -> bool:
        return mounted is True and ready and not busy and page.get_mapped()

    def edit_key(_button: Any, key: tuple[str, str] | None = None) -> None:
        nonlocal active_dialog
        if not can_edit() or active_dialog is not None:
            return
        dialog, content = _form_dialog(Adw, Gtk, "Add Key" if key is None else "Replace Key")
        fields = Adw.PreferencesGroup(title="Key details", description=(
            "Use 1–64 letters (A–Z), digits, or underscores for Name, for example OPENAI_API_KEY. "
            if key is None else "The name stays the same. Saving replaces the old secret value. "
        ) + "About is optional: what is this key for? Saved secret values can’t be viewed again here.")
        name_row = Adw.EntryRow(title="Name", editable=key is None)
        about_row = Adw.EntryRow(title="About")
        for entry in (name_row, about_row):
            # Undo must not restore a secret accidentally pasted into metadata.
            entry.get_delegate().set_enable_undo(False)
        if key is not None:
            name_row.set_text(key[0])
            about_row.set_text(key[1])
        value_row = _password_row(Adw, Gtk, "Secret Value")
        for entry in (name_row, about_row, value_row):
            fields.add(entry)
        content.append(fields)
        error_label = Gtk.Label(xalign=0, wrap=True, visible=False)
        content.append(error_label)
        save = _form_actions(Gtk, dialog, content, "Save Key")

        def clear_fields(_dialog: Any) -> None:
            value_row.set_text("")
            about_row.set_text("")
            if key is None:
                name_row.set_text("")

        def closed(_dialog: Any) -> None:
            nonlocal active_dialog
            clear_fields(dialog)
            active_dialog = None

        def save_key(_widget: Any) -> None:
            if active_dialog is not dialog or not can_edit():
                return
            value = value_row.get_text()
            value_row.set_text("")
            name = name_row.get_text() if key is None else key[0]
            about = about_row.get_text()
            error = _put_error(name, about, value)
            if error:
                if key is None and value and value in name:
                    name_row.set_text("")
                if value and value in about:
                    about_row.set_text("")
            elif key is None and name in names:
                error = "That name is already in use. Choose Replace on the existing key to update it."
            if error:
                error_label.set_text(error)
                error_label.set_visible(True)
                return
            clear_fields(dialog)
            dialog.close()
            submit_change(partial(put_key, name, about, value, page), "Saving key…", _SAVE_UNCONFIRMED)

        save.connect("clicked", save_key)
        value_row.connect("entry-activated", save_key)
        dialog.connect("closed", closed)
        dialog.connect("unmap", clear_fields)
        active_dialog = dialog
        dialog.present(page)
        (name_row if key is None else value_row).get_delegate().grab_focus()

    def confirm_delete(_button: Any, name: str) -> None:
        nonlocal active_dialog
        if not can_edit() or active_dialog is not None:
            return
        dialog = Adw.AlertDialog(heading=f"Delete {name}?", body=(
            "Its secret value will be permanently erased from your encrypted vault. "
            "Scripts that use this key will stop working until you save a new value under the same name."
        ))
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("delete", "Delete")
        dialog.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        active_dialog = dialog

        def responded(_dialog: Any, response: str) -> None:
            nonlocal active_dialog
            active_dialog = None
            if response == "delete" and can_edit():
                submit_change(partial(delete_key, name, page), "Deleting key…", _DELETE_UNCONFIRMED)

        dialog.connect("response", responded)
        dialog.present(page)

    def invalidate() -> None:
        nonlocal list_request, ready
        list_request += 1
        ready = False
        controls()
        if active_dialog is not None:
            active_dialog.close()

    def vault_loaded(state: bool | None) -> None:
        nonlocal mounted
        if not page.get_mapped():
            return
        mounted = state
        if state is not True:
            invalidate()
        if not busy:
            refresh()

    def unmapped(_page: Any) -> None:
        nonlocal mounted
        mounted = None
        invalidate()

    add.connect("clicked", edit_key)
    retry.connect("clicked", lambda _button: refresh())
    page.connect("unmap", unmapped)
    return vault_loaded


def _add_security_row(Adw: Any, GLib: Any, Gtk: Any, page: Any, group: Any, *,
                      title: str, description: str, enable: str, disable: str, warn_on: bool,
                      read: Callable[[], bool], write: Callable[[Any, bool], dict[str, Any] | None]) -> None:
    row = Adw.ActionRow(title=title, subtitle="Checking this setting…", use_markup=False, selectable=False)
    button = Gtk.Button(label="Change…", valign=Gtk.Align.CENTER, sensitive=False)
    button.update_property([Gtk.AccessibleProperty.LABEL], [f"Change {title}"])
    row.add_suffix(button)
    row.set_activatable_widget(button)
    group.add(row)
    current: bool | None = None
    busy = False
    confirmation = None

    def render(note: str = "") -> None:
        state = "Unavailable" if current is None else ("On" if current else "Off")
        row.set_subtitle(f"{state} · {description}" + (f"\n{note}" if note else ""))
        button.set_sensitive(current is not None and not busy)

    def refresh(*_args: Any, expected: bool | None = None, note: str = "") -> None:
        nonlocal busy
        if busy:
            return
        busy = True
        button.set_sensitive(False)

        def loaded(value: bool | None, error: str | None) -> bool:
            nonlocal current, busy
            current = value if error is None else None
            busy = False
            if expected is not None and current is not expected:
                render("The requested change could not be confirmed.")
            else:
                render(note)
            return False

        _common._background(GLib, read, loaded)

    def clicked(_button: Any) -> None:
        nonlocal confirmation
        if busy or current is None or confirmation is not None or not page.get_mapped():
            return
        desired = not current
        action = "Turn on" if desired else "Turn off"
        dialog = Adw.AlertDialog(heading=f"{action}: {title}?", body=enable if desired else disable)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", action)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.DESTRUCTIVE if desired == warn_on
                                       else Adw.ResponseAppearance.SUGGESTED)
        confirmation = dialog

        def responded(_dialog: Any, response: str) -> None:
            nonlocal confirmation, busy
            confirmation = None
            if response != "apply" or not page.get_mapped():
                return
            busy = True
            render("Changing this setting…")

            def finished(receipt: dict[str, Any] | None, error: str | None) -> bool:
                nonlocal busy
                busy = False
                if error is None and receipt is not None and _common._receipt_ok(receipt):
                    refresh(expected=desired)
                else:
                    note = ("No change was made."
                            if receipt is None and error is None else "Could not confirm the change.")
                    refresh(note=note)
                return False

            _common._background(GLib, lambda: write(page, desired), finished)

        dialog.connect("response", responded)
        dialog.present(page)

    def unmapped(_page: Any) -> None:
        nonlocal confirmation
        if confirmation is not None:
            dialog, confirmation = confirmation, None
            dialog.force_close()

    button.connect("clicked", clicked)
    page.connect("map", refresh)
    page.connect("unmap", unmapped)


def _add_access_security(Adw: Any, GLib: Any, Gtk: Any, page: Any) -> None:
    group = _common._group(Adw, page, "Access and Security")
    _add_security_row(
        Adw, GLib, Gtk, page, group, title="Require Appliance PIN", description=_PIN_DESCRIPTION,
        enable="Sensitive settings changes will require Appliance PIN confirmation.",
        disable="Sensitive settings changes will no longer require Appliance PIN confirmation.",
        warn_on=False, read=pin_lock.read_required, write=pin_lock.write_required,
    )
    _add_security_row(
        Adw, GLib, Gtk, page, group, title="Passwordless sudo",
        description="Lets the owner run administrator commands without entering the Owner Password.",
        enable="Administrator commands can run without asking for the Owner Password.",
        disable="Administrator commands will require the Owner Password again.",
        warn_on=True, read=sudo_mode.read_mode, write=sudo_mode.write_mode,
    )


def build_widget() -> Any:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _common._page(Adw, PLUG)
    vault = _common._group(Adw, page, "Encrypted Vault")
    vault.set_description(
        "This device keeps an encrypted vault on its drive to protect your keys and credentials."
    )
    vault_loaded = _add_keyring(Adw, GLib, Gtk, page)
    refresh = _add_vault_rows(Adw, GLib, Gtk, page, vault, vault_loaded)
    _add_admin_password_row(Adw, GLib, Gtk, page, vault)
    _add_appliance_pin_group(Adw, GLib, Gtk, page)
    _add_access_security(Adw, GLib, Gtk, page)
    _add_flip_breaker_group(Adw, GLib, Gtk, page)
    page.connect("map", refresh)
    return page
