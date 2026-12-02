"""Backup drive and HomeServer pairing in the appliance settings shell."""
from __future__ import annotations

import re
import threading
from typing import Any, Callable

from . import _common, notifications
from ._attendance import GATE, PIN_REFUSALS

PLUG = {"id": "backups", "title": "Backups", "icon": "drive-harddisk-symbolic", "order": 45, "parent": None}
DRIVE_DOOR = "/api/v1/storage/backup/drive/card"
PENDING_DOOR = notifications._PENDING_NOTIFICATIONS_DOOR
PAIR_DOOR = notifications._PAIR_YES_DOOR
EXPLAIN = ("Plug a USB drive into this box, then add it from your HomeServer's Backups tab. "
           "Copies mirror here automatically so one lost room does not take every copy.")
_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
_DEVICE = re.compile(r"/dev/[A-Za-z0-9._-]{1,128}\Z")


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
        return {"state": "mounted", "model": card.get("model") or "Backup drive",
                "size": _size(card.get("sizeBytes")), "used": _size(card.get("usedBytes")),
                "free": _size(card.get("freeBytes")),
                "health": {"passed": "Healthy", "failed": "Needs attention"}.get(card.get("health"), "Not available"),
                "last_copy": card.get("lastCopy") or "Not available"}
    candidates = card.get("candidates")
    if not isinstance(candidates, list):
        return {"state": "unavailable", "message": "Backup drive information is unavailable. Try Refresh."}
    rows = []
    for drive in candidates:
        if not isinstance(drive, dict):
            continue
        rows.append({"model": drive.get("model") or "USB drive", "size": _size(drive.get("sizeBytes")),
                     "description": "Blank — ready to format" if drive.get("blank") is True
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


def build_widget() -> Any:
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _common._page(Adw, PLUG)
    group = Adw.PreferencesGroup()
    page.add(group)
    listing = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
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

    def render(model: dict[str, Any]) -> None:
        clear_listing()
        drive = model["drive"]
        if drive["state"] == "mounted":
            row(drive["model"], f"Size: {drive['size']} · Used: {drive['used']} · Free: {drive['free']}")
            row("Health", drive["health"])
            row("Last copy", str(drive["last_copy"]))
        elif drive["state"] == "candidates":
            for candidate in drive["drives"]:
                row(candidate["model"], f"{candidate['size']} · {candidate['description']}")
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
    return page
