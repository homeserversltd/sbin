"""Folder copies and backup-drive pairing in the appliance settings shell."""
from __future__ import annotations

import ipaddress
import json
import re
import threading
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from typing import Any, Callable, TypeGuard
from urllib.parse import urlsplit

from agathodaimon._envelope import wipe_bytes

from . import _common, notifications
from ._attendance import GATE, PIN_REFUSALS

PLUG = {"id": "backups", "title": "Backups", "icon": "drive-harddisk-symbolic", "order": 47, "parent": None}
DRIVE_DOOR = "/api/v1/storage/backup/drive/card"
UNLOCK_DOOR = "/api/v1/storage/backup/drive/unlock"
PENDING_DOOR = notifications._PENDING_NOTIFICATIONS_DOOR
PAIR_DOOR = notifications._PAIR_YES_DOOR
FOLDERS_DOOR = "/api/v1/storage/backup/box-sync/folders"
LIST_DOOR = "/api/v1/storage/backup/local-folders/list"
PUSH_DOOR = "/api/v1/storage/backup/box-sync/push"
LINK_DOOR = "/api/v1/storage/backup/box-sync/link"
LAST_COPY_DOOR = "/api/v1/storage/backup/box-sync/last-copy"
EXPLAIN = ("Keep a copy of folders from this box on your HomeServer. To keep an extra copy of "
           "HomeServer backups here, plug in a USB drive and pair it from your HomeServer's Backups tab.")
_COPY_UNCONFIRMED = "Could not confirm the copy. Try again."
_HOME_UNPROVEN = "Could not reach HomeServer. Check that it is on, then try again."
_LINK_UNCONFIRMED = "Could not link this box to your HomeServer. Try again."
_LINK_REQUIRED = ("box-sync-credential-unavailable", "box-sync-peer-unknown")
_HOME = "/home/owner"
_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
_DEVICE = re.compile(r"/dev/[A-Za-z0-9._-]{1,128}\Z")
_RECORD_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}"
                        r"(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|\+00:00)")
_FolderSelection = tuple[dict[str, str], bool | None, str | None]


def _size(value: Any) -> str:
    if type(value) is not int or value < 0:
        return "Not available"
    number = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if number < 1000 or unit == "PB":
            return f"{number:.1f} {unit}" if unit != "B" else f"{value} B"
        number /= 1000
    return "Not available"


def project_drive(card: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(card, dict) or card.get("ok") is not True or type(card.get("present")) is not bool:
        return {"state": "unavailable", "message": "Backup drive information is unavailable. Try Refresh."}
    if card["present"]:
        try:
            entry = card["lastCopy"]
            copied_at = _record_time(entry, ("ok", "failed", "refused"))
        except (KeyError, ValueError):
            last_copy = None
        else:
            if copied_at is None:
                last_copy = "No copy from your HomeServer on this box's record."
            else:
                word = {"ok": "done", "failed": "did not finish", "refused": "refused"}[entry["outcome"]]
                last_copy = f"{copied_at} · {word}"
        return {"state": "mounted", "model": card.get("model") or "Backup drive",
                "size": _size(card.get("sizeBytes")), "used": _size(card.get("usedBytes")),
                "free": _size(card.get("freeBytes")),
                "health": {"passed": "Healthy", "failed": "Needs attention"}.get(card.get("health"), "Not available"),
                "last_copy": last_copy}
    candidates = card.get("candidates")
    if not isinstance(candidates, list):
        return {"state": "unavailable", "message": "Backup drive information is unavailable. Try Refresh."}
    rows = []
    for drive in candidates:
        if not isinstance(drive, dict):
            continue
        device = drive.get("device")
        locked = (drive.get("hasRoleLabel") is True and isinstance(device, str)
                  and _DEVICE.fullmatch(device) is not None and device not in ("/dev/.", "/dev/.."))
        rows.append({"model": drive.get("model") or "USB drive", "size": _size(drive.get("sizeBytes")),
                     "device": device if locked else None,
                     "description": "Locked backup drive" if locked else
                     "Blank — ready to format" if drive.get("blank") is True
                     else "Has files — will erase when paired"})
    return {"state": "candidates", "drives": rows} if rows else {
        "state": "empty", "message": "No USB backup drive plugged in yet."}


def project_asks(receipt: dict[str, Any], own_mac: str) -> list[dict[str, Any]]:
    if not isinstance(own_mac, str) or not _MAC.fullmatch(own_mac):
        return []
    rows = receipt.get("notifications") if isinstance(receipt, dict) else None
    if not isinstance(rows, list):
        return []
    asks = []
    for row in rows:
        if not isinstance(row, dict) or row.get("state") != "pending":
            continue
        act = row.get("act")
        if not isinstance(act, dict) or act.get("verb") != "pair-yes":
            continue
        target, fields = act.get("target"), act.get("fields")
        if not isinstance(target, dict) or not isinstance(target.get("mac"), str) or target["mac"].lower() != own_mac:
            continue
        if not isinstance(fields, dict):
            continue
        mac, size = fields.get("homeserver_mac"), fields.get("main_size_bytes")
        if not isinstance(mac, str) or not _MAC.fullmatch(mac) or type(size) is not int or size < 1:
            continue
        asks.append({"title": row.get("title") if isinstance(row.get("title"), str) else "HomeServer backup request",
                     "body": row.get("body") if isinstance(row.get("body"), str) else "",
                     "fields": {"homeserver_mac": mac, "main_size_bytes": size}})
    return asks


def read_model() -> dict[str, Any]:
    try:
        drive = project_drive(_common._direct_request(DRIVE_DOOR, timeout=30))
    except RuntimeError:
        drive = {"state": "unavailable", "message": "Backup drive information is unavailable. Try Refresh."}
    try:
        receipt = _common._settings_request(PENDING_DOOR, {})
        noun, verb = PENDING_DOOR.removeprefix("/api/v1/").rsplit("/", 1)
        stop = receipt.get("stop")
        if (not _common._receipt_ok(receipt) or receipt.get("gateway") == "unreachable"
                or receipt.get("schema") != "caduceus.staff.receipt.v1"
                or not isinstance(stop, dict) or stop.get("noun") != noun or stop.get("verb") != verb
                or not isinstance(receipt.get("notifications"), list)):
            raise RuntimeError("unavailable")
        own_mac = notifications._own_mac()
        if not own_mac:
            raise RuntimeError("unavailable")
        asks = project_asks(receipt, own_mac)
        ask_message = ""
    except RuntimeError:
        asks = []
        ask_message = "HomeServer requests are unavailable. Try Refresh."
    return {"drive": drive, "asks": asks, "ask_message": ask_message}


def _refusal(receipt: dict[str, Any]) -> str:
    if _common._refusal_signal(receipt) in PIN_REFUSALS:
        return "Admin Mode needs to be renewed. Press Yes to try pairing again."
    return {
        "backup-pair-drive-absent": "Plug a backup drive into this box, then try again.",
        "backup-pair-drive-choice-required": "Choose one of the available USB drives and try again.",
        "backup-pair-drive-needs-format": "This drive needs formatting before it can hold backups.",
        "nas-drive-not-blank": "This drive has files and must be erased before it can hold backups.",
        "nas-backup-too-small": "This drive is too small for your HomeServer's files.",
        "backup-pair-ask-not-standing": "Your HomeServer is no longer asking this box to hold a drive.",
        "backup-pair-already-accepted": "This box is already paired with your HomeServer.",
        "mirror-home-unproven": "This box cannot confirm your HomeServer. Check your connection and try again.",
        "nas-prefire-unavailable": "The drive could not be checked. Try again.",
        "agathodaimon-nas-device-mounted": "That drive is in use. Choose another drive.",
    }.get(_common._refusal_signal(receipt), "The backup drive could not be paired. Try again.")


def run_pair(ask: dict[str, Any], choose: Callable[[list[dict[str, Any]]], str | None],
             confirm: Callable[[str], bool], prompt_pin: Callable[[], str | None]) -> dict[str, Any]:
    body = dict(ask["fields"])
    attendance_recovered = False
    choice_offered = False
    flash_sent = False
    while True:
        receipt = _common._settings_request(PAIR_DOOR, body, timeout=180)
        if _common._receipt_ok(receipt):
            return receipt
        signal = _common._refusal_signal(receipt)
        if signal in PIN_REFUSALS and not attendance_recovered:
            attendance_recovered = True
            GATE.ask(prompt_pin)
            # A refused flash is not repeated automatically: the owner can
            # press Yes again and confirm the drive before a new attempt.
            if flash_sent:
                return receipt
            continue
        if signal == "backup-pair-drive-choice-required" and not choice_offered and not flash_sent:
            choice_offered = True
            values = receipt.get("candidates")
            if not isinstance(values, list):
                return receipt
            candidates = [row for row in values if isinstance(row, dict) and isinstance(row.get("device"), str)
                          and _DEVICE.fullmatch(row["device"]) and row["device"] not in ("/dev/.", "/dev/..")]
            if not candidates:
                return receipt
            selected = choose(candidates)
            if selected not in [row["device"] for row in candidates]:
                return receipt
            body["device"] = selected
            continue
        if signal in ("nas-drive-not-blank", "backup-pair-drive-needs-format") and not flash_sent:
            message = ("This drive has files. Erasing it removes those files. Enter your PIN to erase it and use it for backups."
                       if signal == "nas-drive-not-blank" else
                       "This drive must be formatted for backups. Enter your PIN to format it.")
            if confirm(message) is True:
                body["flash"] = True
                flash_sent = True
                continue
        return receipt


def _folder_request(door: str, fields: dict[str, Any], prompt_pin: Callable[[], str | None] | None = None,
                    *, timeout: int = 40) -> dict[str, Any]:
    # The shared transport supplies GATE.headers() on every POST, including the retry.
    receipt = _common._settings_request(door, fields, timeout=timeout)
    if (prompt_pin is not None and not _common._receipt_ok(receipt)
            and _common._refusal_signal(receipt) in PIN_REFUSALS):
        GATE.ask(prompt_pin)
        return _common._settings_request(door, fields, timeout=timeout)
    return receipt


def _backup_receipt_ok(receipt: dict[str, Any], door: str) -> bool:
    noun, verb = door.removeprefix("/api/v1/").rsplit("/", 1)
    stop = receipt.get("stop")
    return (_common._receipt_ok(receipt) and receipt.get("schema") == "caduceus.staff.receipt.v1"
            and isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb)


def _relative_folder(path: Any) -> TypeGuard[str]:
    return (isinstance(path, str) and "\x00" not in path
            and all(part and not part.startswith(".") for part in path.split("/")))


def _selected_folders(receipt: dict[str, Any]) -> _FolderSelection | None:
    if not isinstance(receipt, dict):
        return None
    folders, full_paths = receipt.get("folders"), receipt.get("fullPaths")
    if (_backup_receipt_ok(receipt, FOLDERS_DOOR) and not _common._refusal_signal(receipt)
            and receipt.get("root") == _HOME and isinstance(folders, list)
            and isinstance(full_paths, list) and len(full_paths) == len(folders)
            and all(_relative_folder(path) for path in folders)
            and all(isinstance(path, str) and path.startswith("/") for path in full_paths)):
        linked = receipt.get("linked")
        destination = receipt.get("destination")
        return (dict(zip(folders, full_paths)), linked if isinstance(linked, bool) else None,
                destination if _absolute_folder(destination) else None)
    return None


def _list_receipt(receipt: Any) -> TypeGuard[dict[str, Any]]:
    if not isinstance(receipt, dict) or receipt.get("schema") != "caduceus.staff.receipt.v1":
        return False
    noun, verb = LIST_DOOR.removeprefix("/api/v1/").rsplit("/", 1)
    stop = receipt.get("stop")
    return isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb


def _absolute_folder(path: Any) -> TypeGuard[str]:
    return isinstance(path, str) and path.startswith("/") and "\x00" not in path


def _house_folders(receipt: Any) -> list[tuple[str, str]] | None:
    if (not _list_receipt(receipt) or not _common._receipt_ok(receipt)
            or _common._refusal_signal(receipt) or receipt.get("path") != ""):
        return None
    full_path, folders = receipt.get("fullPath"), receipt.get("folders")
    if not _absolute_folder(full_path) or full_path != receipt.get("root") or not isinstance(folders, list):
        return None
    rows = []
    for folder in folders:
        if not isinstance(folder, dict):
            return None
        key, full_path = folder.get("path"), folder.get("fullPath")
        if not _relative_folder(key) or not _absolute_folder(full_path):
            return None
        rows.append((key, full_path))
    return rows


def _typed_folder(receipt: Any) -> tuple[str | None, str | None, str]:
    fallback = "That folder could not be checked right now. Try again."
    if not _list_receipt(receipt):
        return None, None, fallback
    signal = _common._refusal_signal(receipt)
    if _common._receipt_ok(receipt) and not signal:
        key, full_path = receipt.get("path"), receipt.get("fullPath")
        if key == "":
            return None, full_path if _absolute_folder(full_path) else None, "Type the full path of a folder to add."
        if _relative_folder(key) and _absolute_folder(full_path):
            return key, full_path, ""
    root = receipt.get("root")
    if signal == "agathodaimon-backup-local-folders-path-invalid" and _absolute_folder(root):
        return None, None, f"That path cannot be copied. Type a full path inside {root}, with no hidden folders in it."
    return None, None, {
        "agathodaimon-backup-local-folders-path-unavailable": "No folder was found at that path.",
        "agathodaimon-backup-local-folders-symlink": "That folder is a link, so it cannot be copied.",
        "agathodaimon-backup-local-folders-cross-device": "That folder is on another disk, so it cannot be copied.",
        "agathodaimon-backup-local-folders-root-absent": "This box has no owner folder to copy from.",
    }.get(signal, fallback)


def _copy_status(receipt: dict[str, Any], *, fallback: str = _COPY_UNCONFIRMED) -> str:
    signal = _common._refusal_signal(receipt)
    if signal == "box-sync-peer-unknown":
        return ("Your HomeServer does not know this box yet. On your HomeServer, "
                "open Backups and add this box.")
    if _backup_receipt_ok(receipt, PUSH_DOOR):
        if receipt.get("outcome") == "ok" and not signal:
            return "Folders copied to HomeServer."
        if receipt.get("outcome") == "skipped" and signal == "box-sync-no-folders":
            return "No folders were copied. Choose folders to copy."
    if signal == "box-sync-home-unproven":
        return _HOME_UNPROVEN
    return fallback


def _link_refusal(signal: str) -> str:
    if signal in PIN_REFUSALS:
        return "Admin Mode needs to be renewed. Reopen Settings and try again."
    return {
        "box-sync-link-pin-wrong": "That HomeServer PIN did not match. Try again.",
        "box-sync-link-pin-required": "Enter your HomeServer PIN.",
        "box-sync-home-unproven": _HOME_UNPROVEN,
    }.get(signal, _LINK_UNCONFIRMED)


def _link_home(pin: str) -> str:
    """Send the PIN once to local Caduceus, with no proxy or redirect."""
    try:
        url = urlsplit(_common.CADUCEUS_URL)
        host = url.hostname or ""
        if (url.scheme not in ("http", "https") or url.username is not None or url.password is not None
                or url.path not in ("", "/") or url.query or url.fragment
                or not (host == "localhost" or ipaddress.ip_address(host).is_loopback)):
            return _LINK_UNCONFIRMED
        connect = HTTPSConnection if url.scheme == "https" else HTTPConnection
        connection = connect(host, url.port, timeout=40)
        try:
            body = bytearray(json.dumps({"flags": {"inlet": {"pin": pin}}}), "ascii")
            pin = ""
            try:
                connection.request("POST", LINK_DOOR, body=body,
                                   headers={"Content-Type": "application/json", **GATE.headers()})
            finally:
                wipe_bytes(body)
            with connection.getresponse() as response:
                status = response.status
                receipt = json.loads(response.read(256 * 1024))
        finally:
            connection.close()
    except (HTTPException, OSError, ValueError, RecursionError):
        return _LINK_UNCONFIRMED
    if not isinstance(receipt, dict):
        return _LINK_UNCONFIRMED
    signal = _common._refusal_signal(receipt)
    if 200 <= status < 300 and _backup_receipt_ok(receipt, LINK_DOOR) and not signal:
        return ""
    return _link_refusal(signal)


def _unlock_drive(device: str, password: str | None, prompt_pin: Callable[[], str | None]) -> tuple[bool, str]:
    """Send the secret only to local Caduceus, without redirects or proxying."""
    try:
        url = urlsplit(_common.CADUCEUS_URL)
        host = url.hostname or ""
        if (url.scheme not in ("http", "https") or url.username is not None or url.password is not None
                or url.path not in ("", "/") or url.query or url.fragment
                or not (host == "localhost" or ipaddress.ip_address(host).is_loopback)):
            return False, "backup-drive-unlock-unavailable"
        connect = HTTPSConnection if url.scheme == "https" else HTTPConnection
        for attempt in range(2):
            fields = {"device": device}
            if password is not None:
                fields["passphrase"] = password
            body = bytearray(json.dumps(fields), "utf-8")
            fields.clear()
            connection = connect(host, url.port, timeout=240)
            try:
                try:
                    connection.request("POST", UNLOCK_DOOR, body=body,
                                       headers={"Content-Type": "application/json", **GATE.headers()})
                finally:
                    wipe_bytes(body)
                with connection.getresponse() as response:
                    status = response.status
                    receipt = json.loads(response.read(256 * 1024))
            finally:
                connection.close()
            if not isinstance(receipt, dict):
                break
            signal = _common._refusal_signal(receipt)
            if signal in PIN_REFUSALS and attempt == 0:
                GATE.ask(prompt_pin)
                continue
            return 200 <= status < 300 and _common._receipt_ok(receipt), signal
    except (HTTPException, OSError, ValueError, RecursionError, RuntimeError):
        pass
    finally:
        password = None
    return False, "backup-drive-unlock-unavailable"


def _unlock_message(signal: str) -> str:
    return {
        "backup-drive-passphrase-wrong": "That password did not match. Try again.",
        "backup-drive-absent": "Plug in the backup drive and try again.",
        "backup-drive-choice-required": "The backup drive could not be identified. Refresh and try again.",
        "backup-drive-key-store-failed": "The password could not be saved in this device's vault. Try again.",
        "backup-drive-not-luks2": "This drive is not a supported encrypted backup drive.",
        "backup-drive-not-xfs": "This drive does not contain a supported backup filesystem.",
        "backup-drive-mount-failed": "The backup drive could not be mounted. Try again.",
    }.get(signal, "The backup drive could not be unlocked. Try again.")


def _copy_numbers(receipt: dict[str, Any]) -> str:
    count, size = receipt.get("fileCount"), receipt.get("totalBytes")
    parts = []
    if type(count) is int and count >= 0:
        parts.append(f"{count:,} {'file' if count == 1 else 'files'}")
    if type(size) is int and size >= 0:
        parts.append(_size(size))
    return " · ".join(parts)


def _record_time(entry: Any, allowed: tuple[str, ...]) -> str | None:
    from datetime import datetime

    if entry is None:
        return None
    if not isinstance(entry, dict):
        raise ValueError("invalid copy record entry")
    at, outcome, signal, duration = (entry.get(key) for key in ("at", "outcome", "signal", "durationMs"))
    if (not isinstance(at, str) or not _RECORD_AT.fullmatch(at)
            or not isinstance(outcome, str) or outcome not in allowed
            or not isinstance(signal, str) or not re.fullmatch(r"[a-z0-9-]{1,40}", signal)
            or type(duration) is not int or duration < 0):
        raise ValueError("invalid copy record entry")
    try:
        local = datetime.fromisoformat(at).astimezone()
    except (OverflowError, OSError) as error:
        raise ValueError("invalid copy record time") from error
    month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[local.month - 1]
    day = f"{month} {local.day}"
    if local.year != datetime.now().year:
        day += f", {local.year}"
    return f"{day}, {local.hour % 12 or 12}:{local.minute:02d} {'AM' if local.hour < 12 else 'PM'}"


def _record_rows(receipt: dict[str, Any]) -> list[tuple[str, str]] | None:
    if (not isinstance(receipt, dict) or not _backup_receipt_ok(receipt, LAST_COPY_DOOR)
            or receipt.get("firstMissingSignal") != "none"):
        return None
    try:
        copied_at = _record_time(receipt["lastCopy"], ("ok",))
        last_try = receipt["lastTry"]
        tried_at = _record_time(last_try, ("ok", "failed", "refused"))
    except (KeyError, ValueError):
        return None
    rows = [("Last copied", copied_at or "No copy on this box's record.")]
    if tried_at is not None and last_try["outcome"] != "ok":
        reason = _copy_status({"firstMissingSignal": last_try["signal"]}, fallback="The copy did not go through.")
        rows.append(("Not copied since", f"{tried_at}\n{reason}"))
    return rows


def _info_button(Gtk: Any, label: str, text: str) -> Any:
    button = Gtk.MenuButton(icon_name="help-about-symbolic", valign=Gtk.Align.CENTER, tooltip_text=text)
    button.add_css_class("flat")
    button.set_focusable(True)
    button.update_property([Gtk.AccessibleProperty.LABEL], [label])
    popover = Gtk.Popover()
    popover.set_child(Gtk.Label(label=text, wrap=True, max_width_chars=40))
    button.set_popover(popover)
    return button


def _present_folder_chooser(Adw: Any, GLib: Any, Gtk: Any, page: Any, folders: dict[str, str],
                            prompt_pin: Callable[[], str | None],
                            on_saved: Callable[[_FolderSelection], None], on_closed: Callable[[], None]) -> Any:
    dialog = Adw.Dialog(title="Choose folders", content_width=560, content_height=560)
    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=18,
                   margin_bottom=12, margin_start=18, margin_end=18)
    dialog.set_child(body)
    scroll = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
    groups = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
    scroll.set_child(groups)
    body.append(scroll)

    usual = Adw.PreferencesGroup(title="Usual folders")
    groups.append(usual)
    list_note = Gtk.Label(label="Loading folders…", xalign=0, wrap=True)
    list_note.add_css_class("dim-label")
    usual.add(list_note)

    another = Adw.PreferencesGroup(title="Another folder")
    groups.append(another)
    entry = Adw.EntryRow(title="Full path of another folder", use_markup=False)
    add = Gtk.Button(label="Add", valign=Gtk.Align.CENTER)
    entry.add_suffix(add)
    another.add(entry)
    answer = Adw.ActionRow(use_markup=False, visible=False)
    answer_icon = Gtk.Image()
    answer.add_prefix(answer_icon)
    another.add(answer)

    save_note = Gtk.Label(xalign=0, wrap=True, visible=False)
    body.append(save_note)
    buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
    body.append(buttons)
    cancel, save = Gtk.Button(label="Cancel"), Gtk.Button(label="Save")
    buttons.append(cancel)
    buttons.append(save)
    save.add_css_class("suggested-action")
    draft = dict(folders)
    usual_checks: dict[str, Any] = {}
    typed_rows: dict[str, tuple[Any, Any]] = {}
    path_start = ""
    busy, closed = True, False

    def update_controls() -> None:
        if busy and (focus := dialog.get_focus()) is not None and focus.is_ancestor(entry):
            # Let GtkText receive focus-out before its row becomes insensitive.
            dialog.set_focus(None)
        for widget in (usual, entry, add):
            widget.set_sensitive(not busy)
        for _row, remove in typed_rows.values():
            remove.set_sensitive(not busy)
        save.set_sensitive(not busy and draft.keys() != folders.keys())

    def add_usual_row(key: str, full_path: str) -> None:
        row = Adw.ActionRow(title=full_path, use_markup=False)
        check = Gtk.CheckButton(active=key in draft, valign=Gtk.Align.CENTER)
        check.update_property([Gtk.AccessibleProperty.LABEL], [full_path])
        row.add_prefix(check)
        row.set_activatable_widget(check)

        def toggled(button: Any) -> None:
            if button.get_active():
                draft.setdefault(key, full_path)
            else:
                draft.pop(key, None)
            update_controls()

        check.connect("toggled", toggled)
        usual_checks[key] = check
        usual.add(row)

    def show_typed_row(key: str, full_path: str) -> None:
        if key not in typed_rows:
            row = Adw.ActionRow(use_markup=False)
            remove = Gtk.Button(label="Remove", valign=Gtk.Align.CENTER)

            def remove_folder(_button: Any) -> None:
                if not busy and not closed:
                    draft.pop(key, None)
                    typed_rows.pop(key, None)
                    another.remove(row)
                    update_controls()

            remove.connect("clicked", remove_folder)
            row.add_suffix(remove)
            another.add(row)
            typed_rows[key] = (row, remove)
        row, remove = typed_rows[key]
        row.set_title(full_path)
        remove.update_property([Gtk.AccessibleProperty.LABEL], [f"Remove {full_path}"])

    def listed(receipt: Any, _error: Any) -> bool:
        nonlocal busy, path_start
        if closed:
            return False
        root = receipt.get("root") if _list_receipt(receipt) else None
        if _absolute_folder(root):
            path_start = root + "/"
            entry.set_text(path_start)
        rows = _house_folders(receipt)
        if rows is None:
            list_note.set_text("Could not list folders. Close and reopen to try again.")
        elif not rows:
            list_note.set_text("None of the usual folders were found on this box. Type a full path below.")
        else:
            list_note.set_visible(False)
            for key, full_path in rows:
                add_usual_row(key, full_path)
        for key, full_path in draft.items():
            if key not in usual_checks:
                show_typed_row(key, full_path)
        busy = False
        update_controls()
        return False

    def add_folder(_widget: Any) -> None:
        nonlocal busy
        if busy or closed:
            return
        typed = entry.get_text()
        busy = True
        update_controls()

        def checked(result: Any, _error: Any) -> bool:
            nonlocal busy
            if closed:
                return False
            key, full_path, message = _typed_folder(result)
            if key is not None and full_path is not None:
                check = usual_checks.get(key)
                if key in draft:
                    message = "That folder is already chosen."
                elif check is not None:
                    message = "That folder is on the list above and is now ticked."
                else:
                    message = "That folder is on this box and is now chosen."
                draft[key] = full_path
                if check is not None:
                    check.set_active(True)
                else:
                    show_typed_row(key, full_path)
                entry.set_text(path_start)
            answer_icon.set_from_icon_name("object-select-symbolic" if full_path is not None else "dialog-warning-symbolic")
            answer.set_title(typed if full_path is None else full_path)
            answer.set_subtitle(message)
            answer.set_visible(True)
            busy = False
            update_controls()
            return False

        _common._background(GLib, lambda: _folder_request(LIST_DOOR, {"path": typed}), checked)

    def save_selection(_button: Any) -> None:
        nonlocal busy
        if busy or closed or draft.keys() == folders.keys():
            return
        fields = {"action": "set", "folders": list(draft)}
        busy = True
        update_controls()
        dialog.set_can_close(False)
        cancel.set_sensitive(False)
        save_note.set_text("Saving your folder choices…")
        save_note.set_visible(True)

        def saved(result: Any, _error: Any) -> bool:
            nonlocal busy
            busy = False
            if closed:
                return False
            dialog.set_can_close(True)
            cancel.set_sensitive(True)
            if result is None:
                save_note.set_text("Could not confirm your folder choices. Try saving again.")
                update_controls()
            else:
                on_saved(result)
                dialog.close()
            return False

        _common._background(GLib, lambda: _selected_folders(_folder_request(FOLDERS_DOOR, fields, prompt_pin)), saved)

    def dismissed(_dialog: Any) -> None:
        nonlocal closed
        closed = True
        on_closed()

    entry.connect("entry-activated", add_folder)
    add.connect("clicked", add_folder)
    cancel.connect("clicked", lambda *_: dialog.close())
    save.connect("clicked", save_selection)
    dialog.connect("closed", dismissed)
    update_controls()
    dialog.present(page)
    _common._background(GLib, lambda: _folder_request(LIST_DOOR, {"house": True}), listed)
    return dialog


def _add_folder_section(Adw: Any, GLib: Any, Gtk: Any, page: Any, refresh_button: Any,
                        prompt_pin: Callable[[], str | None]) -> None:
    group = Adw.PreferencesGroup(title="Folders copied to your HomeServer")
    group.set_header_suffix(_info_button(
        Gtk, "About folders copied to your HomeServer",
        "The folders of this box that are kept on your HomeServer. A copy only adds files, "
        "so nothing already on your HomeServer is removed. Choose folders sets which ones are copied, "
        "and Copy to HomeServer now sends them at once."))
    page.add(group)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    group.add(box)

    def boxed_list() -> Any:
        listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, visible=False)
        listing.add_css_class("boxed-list")
        box.append(listing)
        return listing

    def clear_rows(listing: Any) -> None:
        while (child := listing.get_first_child()) is not None:
            listing.remove(child)
        listing.set_visible(False)

    folders_list = boxed_list()
    summary = Gtk.Label(xalign=0, wrap=True)
    summary.add_css_class("dim-label")
    box.append(summary)
    record_list = boxed_list()
    record_error = Gtk.Label(label="This box's record of copies could not be read right now. Refresh and try again.",
                             xalign=0, wrap=True, visible=False)
    record_error.add_css_class("dim-label")
    box.append(record_error)
    quiet = Gtk.Label(label="Copied automatically when HomeServer backs up.", xalign=0, wrap=True)
    quiet.add_css_class("dim-label")
    box.append(quiet)
    actions = Gtk.Box(spacing=8)
    box.append(actions)
    choose = Gtk.Button(label="Choose folders", sensitive=False)
    copy = Gtk.Button(label="Copy to HomeServer now", sensitive=False)
    link = Gtk.Button(label="Link to HomeServer", visible=False)
    actions.append(choose)
    actions.append(link)
    actions.append(copy)
    copy_status = Gtk.Label(xalign=0, wrap=True, visible=False)
    box.append(copy_status)
    copy_numbers = Gtk.Label(xalign=0, wrap=True, visible=False)
    copy_numbers.add_css_class("dim-label")
    box.append(copy_numbers)
    selected: dict[str, str] | None = None
    linked: bool | None = None
    # A sealed local key can exist even after a HomeServer refusal.
    relink_required = False
    folder_dialog = None
    busy = False
    record_generation = 0

    def needs_link() -> bool:
        return linked is False or relink_required

    def update_controls() -> None:
        ready = not busy and folder_dialog is None
        offer_link = needs_link()
        choose.set_sensitive(ready and selected is not None)
        copy.set_visible(not offer_link)
        copy.set_sensitive(ready and not offer_link and bool(selected))
        link.set_visible(offer_link)
        link.set_sensitive(ready and offer_link)

    def show_selection(selection: _FolderSelection | None, *,
                       message: str = "Could not load your folder choices. Use Refresh to try again.") -> None:
        nonlocal selected, linked
        if selection is None:
            selected = None
            group.set_description("")
        else:
            selected, linked, destination = selection
            group.set_description(f"Saved on HomeServer: {destination}" if destination else "")
        clear_rows(folders_list)
        if selected:
            for path in selected.values():
                row = Adw.ActionRow(use_markup=False, title_selectable=True)
                row.set_title(path)
                folders_list.append(row)
            folders_list.set_visible(True)
            summary.set_text("")
        else:
            summary.set_text(message if selected is None else "No folders chosen yet.")
        summary.set_visible(not selected)
        update_controls()

    def clear_record() -> None:
        clear_rows(record_list)
        record_error.set_visible(False)

    def refresh_record() -> None:
        nonlocal record_generation
        record_generation += 1
        generation = record_generation
        clear_record()

        def finish(rows: list[tuple[str, str]] | None, _error: Any) -> bool:
            if generation != record_generation or not page.get_mapped():
                return False
            if rows is None:
                record_error.set_visible(True)
            else:
                for title, subtitle in rows:
                    record_list.append(Adw.ActionRow(use_markup=False, title=title, subtitle=subtitle))
                record_list.set_visible(True)
            return False

        _common._background(GLib, lambda: _record_rows(_common._direct_request(LAST_COPY_DOOR)), finish)

    def request(work: Callable[[], Any], show: Callable[[Any], None]) -> None:
        nonlocal busy
        busy = True
        update_controls()

        def finish(result: Any, _error: Any) -> bool:
            nonlocal busy
            busy = False
            show(result)
            return False

        _common._background(GLib, work, finish)

    def refresh(*_args: Any, renew_attendance: bool = True) -> None:
        if not page.get_mapped():
            return
        refresh_record()
        if busy or folder_dialog is not None:
            return
        show_selection(None, message="Loading your folder choices…")
        prompt = prompt_pin if renew_attendance else None
        request(lambda: _selected_folders(_folder_request(FOLDERS_DOOR, {"action": "get"}, prompt)), show_selection)

    def dialog_closed() -> None:
        nonlocal folder_dialog
        folder_dialog = None
        update_controls()

    def open_chooser(_button: Any) -> None:
        nonlocal folder_dialog
        if not page.get_mapped() or busy or folder_dialog is not None or selected is None:
            return
        folder_dialog = _present_folder_chooser(Adw, GLib, Gtk, page, dict(selected), prompt_pin,
                                                show_selection, dialog_closed)
        update_controls()

    def open_link(_button: Any) -> None:
        nonlocal folder_dialog
        if not page.get_mapped() or busy or folder_dialog is not None or not needs_link():
            return
        dialog = Adw.Dialog(title="Link to HomeServer", content_width=400)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=18,
                          margin_bottom=18, margin_start=18, margin_end=18)
        dialog.set_child(content)
        content.append(Gtk.Label(label="Enter your HomeServer PIN to allow this box to copy folders to your HomeServer.",
                                 xalign=0, wrap=True))
        entry = Gtk.PasswordEntry(placeholder_text="HomeServer PIN", show_peek_icon=False)
        entry.update_property([Gtk.AccessibleProperty.LABEL], ["HomeServer PIN"])
        content.append(entry)
        note = Gtk.Label(xalign=0, wrap=True, visible=False)
        content.append(note)
        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel, submit = Gtk.Button(label="Cancel"), Gtk.Button(label="Link")
        submit.add_css_class("suggested-action")
        buttons.append(cancel)
        buttons.append(submit)
        content.append(buttons)

        def dismissed(_dialog: Any) -> None:
            entry.set_text("")
            if folder_dialog is dialog:
                dialog_closed()

        def submit_pin(_widget: Any) -> None:
            if busy or folder_dialog is not dialog:
                return
            pending_pin = [entry.get_text()]
            entry.set_text("")
            note.set_visible(True)
            if not pending_pin[0]:
                note.set_text(_link_refusal("box-sync-link-pin-required"))
                entry.grab_focus()
                return
            dialog.set_can_close(False)
            entry.set_editable(False)
            cancel.set_sensitive(False)
            submit.set_sensitive(False)
            note.set_text("Linking to HomeServer…")

            def finished(message: str | None) -> None:
                nonlocal linked, relink_required
                pending_pin.clear()  # Also drop the PIN if the worker never started.
                relink_required = message != ""
                if message == "":
                    linked = True
                    copy_status.set_text("This box is linked to your HomeServer.")
                    copy_status.set_visible(True)
                    copy_numbers.set_visible(False)
                    if folder_dialog is dialog:
                        dialog_closed()
                        dialog.force_close()
                    refresh(renew_attendance=False)
                elif folder_dialog is dialog:
                    dialog.set_can_close(True)
                    entry.set_editable(True)
                    cancel.set_sensitive(True)
                    submit.set_sensitive(True)
                    note.set_text(message or _LINK_UNCONFIRMED)
                    entry.grab_focus()
                update_controls()

            request(lambda: _link_home(pending_pin.pop()), finished)

        entry.connect("activate", submit_pin)
        submit.connect("clicked", submit_pin)
        cancel.connect("clicked", lambda *_: dialog.close())
        dialog.connect("closed", dismissed)
        folder_dialog = dialog
        update_controls()
        dialog.present(page)
        entry.grab_focus()

    def start_copy(_button: Any) -> None:
        if not page.get_mapped() or busy or folder_dialog is not None or not selected or needs_link():
            return
        copy_status.set_text("Copying folders to HomeServer…")
        copy_status.set_visible(True)
        copy_numbers.set_text("")
        copy_numbers.set_visible(False)

        def push() -> tuple[str, str, bool]:
            receipt = _folder_request(PUSH_DOOR, {}, prompt_pin)
            signal = _common._refusal_signal(receipt)
            success = _backup_receipt_ok(receipt, PUSH_DOOR) and receipt.get("outcome") == "ok" and not signal
            return _copy_status(receipt), _copy_numbers(receipt) if success else "", signal in _LINK_REQUIRED

        def finished(result: tuple[str, str, bool] | None) -> None:
            nonlocal relink_required
            sentence, numbers, refused = result if result is not None else (_COPY_UNCONFIRMED, "", False)
            if refused:
                relink_required = True
            copy_status.set_text(sentence)
            copy_numbers.set_text(numbers)
            copy_numbers.set_visible(bool(numbers))
            update_controls()
            refresh_record()

        request(push, finished)

    def unmapped(_page: Any) -> None:
        nonlocal record_generation
        record_generation += 1
        clear_record()
        if folder_dialog is not None:
            folder_dialog.force_close()

    choose.connect("clicked", open_chooser)
    copy.connect("clicked", start_copy)
    link.connect("clicked", open_link)
    refresh_button.connect("clicked", refresh)
    page.connect("map", refresh)
    page.connect("unmap", unmapped)


def build_widget() -> Any:
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _common._page(Adw, PLUG)
    group = Adw.PreferencesGroup(title="USB drive in this box")
    group.set_header_suffix(_info_button(
        Gtk, "About the USB drive in this box",
        "The backup drive that your HomeServer fills with a full copy. Your HomeServer copies to it, "
        "and this box only shows what is on it. Plug a drive into this box, then add this box "
        "from your HomeServer's Backups tab."))
    listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
    listing.add_css_class("boxed-list")
    group.add(listing)
    notice = Gtk.Label(label="", xalign=0, wrap=True)
    group.add(notice)
    refresh_button = Gtk.Button(label="Refresh")
    info = Gtk.MenuButton(label="ⓘ", tooltip_text="About backups")
    popover = Gtk.Popover()
    popover.set_child(Gtk.Label(label=EXPLAIN, wrap=True, max_width_chars=42,
                               margin_top=12, margin_bottom=12, margin_start=12, margin_end=12))
    info.set_popover(popover)
    page.header_buttons = (info, refresh_button)
    state = {"alive": False, "busy": False, "generation": 0, "dialog": None}

    def dialog_wait(make_dialog: Callable[[Callable[[Any], None]], None]) -> Any:
        done = threading.Event()
        result = [None]
        def finish(value: Any) -> None:
            result[0] = value
            state["dialog"] = None
            done.set()
        def show() -> bool:
            if not state["alive"]:
                done.set()
            else:
                try:
                    make_dialog(finish)
                except Exception:
                    done.set()
            return False
        GLib.idle_add(show)
        done.wait()
        return result[0]

    def prompt_pin() -> str | None:
        def present(finish: Callable[[Any], None]) -> None:
            dialog = Adw.AlertDialog(heading="Appliance PIN", body="Enter your PIN to enter Admin Mode.")
            entry = Gtk.PasswordEntry()
            entry.set_show_peek_icon(False)
            dialog.set_extra_child(entry)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("continue", "Continue")
            dialog.set_default_response("continue")
            dialog.set_close_response("cancel")
            def response(_dialog: Any, answer: str) -> None:
                value = entry.get_text() if answer == "continue" else None
                entry.set_text("")
                finish(value)
            dialog.connect("response", response)
            entry.connect("activate", lambda _entry: (dialog.emit("response", "continue"), dialog.close()))
            state["dialog"] = dialog
            dialog.present(page)
            entry.grab_focus()
        return dialog_wait(present)

    def choose(candidates: list[dict[str, Any]]) -> str | None:
        def present(finish: Callable[[Any], None]) -> None:
            dialog = Adw.AlertDialog(heading="Choose a backup drive", body="Choose the USB drive to use for backups.")
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            choices = Gtk.StringList.new([f"{row.get('model') or 'USB drive'} · {_size(row.get('sizeBytes'))} · {row['device']}"
                                          for row in candidates])
            dropdown = Gtk.DropDown(model=choices)
            box.append(dropdown)
            dialog.set_extra_child(box)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("choose", "Choose")
            dialog.set_close_response("cancel")
            dialog.connect("response", lambda _dialog, response: finish(
                candidates[dropdown.get_selected()]["device"] if response == "choose"
                and dropdown.get_selected() < len(candidates) else None))
            state["dialog"] = dialog
            dialog.present(page)
        return dialog_wait(present)

    def clear_listing() -> None:
        child = listing.get_first_child()
        while child:
            following = child.get_next_sibling()
            listing.remove(child)
            child = following

    def row(title: str, subtitle: str = "") -> Any:
        item = Adw.ActionRow(title=str(title), subtitle=str(subtitle))
        item.set_use_markup(False)
        listing.append(item)
        return item

    def prompt_drive_password() -> str | None:
        def present(finish: Callable[[Any], None]) -> None:
            dialog = Adw.AlertDialog(
                heading="Unlock backup drive",
                body="Enter the password for this backup drive. It will be saved in this device's vault so it unlocks automatically on boot.")
            entry = Gtk.PasswordEntry(show_peek_icon=False, placeholder_text="Backup drive password")
            entry.update_property([Gtk.AccessibleProperty.LABEL], ["Backup drive password"])
            dialog.set_extra_child(entry)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("unlock", "Unlock")
            dialog.set_default_response("unlock")
            dialog.set_close_response("cancel")

            def response(_dialog: Any, answer: str) -> None:
                value = entry.get_text() if answer == "unlock" else None
                entry.set_text("")
                finish(value)

            dialog.connect("response", response)
            entry.connect("activate", lambda _entry: (dialog.emit("response", "unlock"), dialog.close()))
            state["dialog"] = dialog
            dialog.present(page)
            entry.grab_focus()
        return dialog_wait(present)

    def unlock(device: str, button: Any) -> None:
        if state["busy"] or not state["alive"]:
            return
        state["busy"] = True
        button.set_sensitive(False)
        notice.set_text("Unlocking backup drive…")

        def run() -> None:
            try:
                success, signal = _unlock_drive(device, None, prompt_pin)
                if not success and signal == "backup-drive-passphrase-required":
                    password = prompt_drive_password()
                    if password is None:
                        message = ""
                    elif not password:
                        message = "Enter the backup drive password and try again."
                    else:
                        try:
                            success, signal = _unlock_drive(device, password, prompt_pin)
                        finally:
                            password = None
                        message = "" if success else _unlock_message(signal)
                else:
                    message = "" if success else _unlock_message(signal)
            except Exception:
                success = False
                message = "The backup drive could not be unlocked. Try again."

            def finish() -> bool:
                state["busy"] = False
                if state["alive"]:
                    notice.set_text(message)
                    refresh()
                return False
            GLib.idle_add(finish)
        threading.Thread(target=run, daemon=True).start()

    def render(model: dict[str, Any]) -> None:
        clear_listing()
        drive = model["drive"]
        if drive["state"] == "mounted":
            row(drive["model"], f"Size: {drive['size']} · Used: {drive['used']} · Free: {drive['free']}")
            row("Health", drive["health"])
            if drive["last_copy"] is not None:
                row("Copied from your HomeServer", drive["last_copy"])
        elif drive["state"] in ("candidates", "empty"):
            def add_tick(item: Any, word: str) -> None:
                tick = Gtk.Image(icon_name="object-select-symbolic", valign=Gtk.Align.CENTER, tooltip_text=word)
                tick.update_property([Gtk.AccessibleProperty.LABEL], [word])
                item.add_suffix(tick)

            seen = drive["state"] == "candidates"
            if seen:
                candidates = "\n".join(f"{candidate['model']} · {candidate['size']} · {candidate['description']}"
                                       for candidate in drive["drives"])
                plug_subtitle = f"Seen\n{candidates}"
            else:
                plug_subtitle = drive["message"]
            plug_step = row("Plug a USB drive into this box.", plug_subtitle)
            if seen:
                add_tick(plug_step, "Seen")
                for candidate in drive["drives"]:
                    if candidate["device"] is not None:
                        item = row(candidate["model"], f"{candidate['size']} · {candidate['description']}")
                        button = Gtk.Button(label="Unlock backup drive", valign=Gtk.Align.CENTER,
                                            sensitive=not state["busy"])
                        item.add_suffix(button)
                        button.connect("clicked", lambda control, device=candidate["device"]: unlock(device, control))

            asked = bool(model["asks"])
            add_step = row("On your HomeServer, open Backups and add this box.", "Asked" if asked else "")
            if asked:
                add_tick(add_step, "Asked")
            row("Press Yes here when it asks.")
        else:
            row(drive["message"])
        if model["ask_message"]:
            row(model["ask_message"])
        for ask in model["asks"]:
            item = row(ask["title"], ask["body"])
            button = Gtk.Button(label="Yes", valign=Gtk.Align.CENTER)
            item.add_suffix(button)
            def pressed(_button: Any, selected: dict[str, Any] = ask, active_button: Any = button) -> None:
                if state["busy"]:
                    return
                state["busy"] = True
                active_button.set_sensitive(False)
                notice.set_text("Pairing backup drive…")
                def run() -> None:
                    try:
                        receipt = run_pair(selected, choose, lambda message: GATE.pin_check(page, message), prompt_pin)
                        message = "" if _common._receipt_ok(receipt) else _refusal(receipt)
                    except Exception:
                        message = "The backup drive could not be paired. Try again."
                    def finish() -> bool:
                        state["busy"] = False
                        if state["alive"]:
                            notice.set_text(message)
                            refresh()
                        return False
                    GLib.idle_add(finish)
                threading.Thread(target=run, daemon=True).start()
            button.connect("clicked", pressed)

    def refresh(*_args: Any) -> None:
        if not state["alive"]:
            return
        state["generation"] += 1
        generation = state["generation"]
        def run() -> None:
            model = read_model()
            def finish() -> bool:
                if state["alive"] and generation == state["generation"]:
                    render(model)
                return False
            GLib.idle_add(finish)
        threading.Thread(target=run, daemon=True).start()

    def mapped(_widget: Any) -> None:
        state["alive"] = True
        refresh()

    def unmapped(_widget: Any) -> None:
        state["alive"] = False
        state["generation"] += 1
        if state["dialog"] is not None:
            state["dialog"].close()

    page.connect("map", mapped)
    page.connect("unmap", unmapped)
    refresh_button.connect("clicked", refresh)
    _add_folder_section(Adw, GLib, Gtk, page, refresh_button, prompt_pin)
    page.add(group)
    return page
