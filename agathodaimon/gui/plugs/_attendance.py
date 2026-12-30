"""The settings window's shared service document and attendance."""
from __future__ import annotations

import json
import threading
import uuid
from http.client import HTTPException
from typing import Any, Callable

from . import _common
from ._common import _receipt_ok, _refusal_signal

PIN_REFUSALS = frozenset({
    "exousia-pin-required", "exousia-pin-wrong", "caduceus-attendance-not-current",
})
ATTENDANCE_REFUSALS = PIN_REFUSALS | frozenset({
    "agathodaimon-administrative-pin-required", "caduceus-administrative-pin-required",
    "caduceus-hyalos-read-admin-required",
})


class _Attendance:
    def __init__(self) -> None:
        self.document = str(uuid.uuid4())
        self.attendance = ""
        self.lock = threading.Lock()

    def headers(self) -> dict[str, str]:
        headers = {"x-caduceus-document": self.document}
        if self.attendance:
            headers["x-caduceus-attendance"] = self.attendance
        return headers

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            _, _, raw = _common._local_request(path, method="POST", body=json.dumps(payload).encode("utf-8"),
                                               headers={"Content-Type": "application/json", **self.headers()}, timeout=30)
            receipt = json.loads(raw)
        except (OSError, HTTPException, ValueError, UnicodeDecodeError) as error:
            raise RuntimeError("Could not get a readable response from the system service") from error
        if not isinstance(receipt, dict):
            raise RuntimeError("The system service returned an invalid response")
        return receipt

    def check(self, pin: str) -> bool:
        try:
            return self._post("/api/v1/exousia/verify", {"pin": pin}).get("verified") is True
        except Exception:
            return False
        finally:
            pin = ""

    def pin_check(self, parent: Any, body: str = "Enter your PIN to confirm.") -> bool:
        return self.pin_confirm(parent, body) is not None

    def reopen_inline(self, widget: Any, title: str = "Enter Appliance PIN",
                      body: str = "Your session expired. Enter your PIN to continue.",
                      *, stale_attendance: str | None = None) -> bool:
        """Reopen the window's attendance from a worker, never from GTK's thread."""
        if threading.current_thread() is threading.main_thread():
            return False
        with self.lock:
            # Another in-flight request may already have renewed this document.
            if stale_attendance is not None and self.attendance and self.attendance != stale_attendance:
                return True
            self.attendance = ""
            pin = self.prompt_pin(widget, body, title=title)
            if not pin:
                return False
            try:
                self.open(pin)
                return True
            except Exception:
                return False
            finally:
                pin = ""

    def prompt_pin(self, widget: Any, body: str, *, title: str = "Appliance PIN",
                   current: Callable[[], bool] | None = None) -> str | None:
        """Collect a PIN for a worker-owned flow; never verify or open attendance here."""
        if threading.current_thread() is threading.main_thread():
            return None
        try:
            import gi
            gi.require_version("Gtk", "4.0")
            gi.require_version("Adw", "1")
            from gi.repository import Adw, GLib, Gtk
        except Exception:
            return None

        done = threading.Event()
        answer: list[str | None] = [None]

        def show() -> bool:
            unmap = None
            try:
                window = widget.get_root() if widget is not None else None
                if (not isinstance(window, Gtk.Window) or not widget.get_mapped()
                        or (current is not None and not current())):
                    done.set()
                    return GLib.SOURCE_REMOVE
                dialog = Adw.AlertDialog(heading=title, body=body)
                entry = Gtk.PasswordEntry(show_peek_icon=False, enable_undo=False)
                entry.set_property("placeholder-text", "PIN")
                dialog.set_extra_child(entry)
                dialog.add_response("cancel", "Cancel")
                dialog.add_response("continue", "Continue")
                dialog.set_default_response("continue")
                dialog.set_close_response("cancel")

                def responded(_dialog: Any, response: str) -> None:
                    if done.is_set():
                        return
                    try:
                        if response == "continue" and (current is None or current()):
                            answer[0] = entry.get_text()
                    finally:
                        try:
                            entry.set_text("")
                            widget.disconnect(unmap)
                        finally:
                            done.set()

                def unmapped(_widget: Any) -> None:
                    responded(dialog, "cancel")
                    dialog.force_close()

                def submit(_entry: Any) -> None:
                    dialog.emit("response", "continue")
                    dialog.close()

                unmap = widget.connect("unmap", unmapped)
                dialog.connect("response", responded)
                entry.connect("activate", submit)
                dialog.present(window)
                entry.grab_focus()
            except Exception:
                if unmap is not None and widget.handler_is_connected(unmap):
                    widget.disconnect(unmap)
                done.set()
            return GLib.SOURCE_REMOVE

        try:
            GLib.idle_add(show)
        except Exception:
            return None
        done.wait()
        pin = answer.pop()
        return pin if current is None or current() else None

    def pin_confirm(self, parent: Any, body: str = "Enter your PIN to confirm.") -> str | None:
        pin = self.prompt_pin(parent, body)
        if pin is None:
            return None
        try:
            return pin if self.check(pin) else None
        finally:
            pin = ""

    def open(self, pin: str) -> None:
        try:
            receipt = self._post("/api/v1/appliance/exousia-attendance/open-one-attendance-for-one-document-by-its-pin-and-document-id", {
                "pin": pin, "documentId": self.document, "documentIncarnation": self.document,
            })
        finally:
            pin = ""
        if not _receipt_ok(receipt):
            if "pin-wrong" in _refusal_signal(receipt):
                raise RuntimeError("PIN not accepted")
            raise RuntimeError("Attendance refused")
        attendance = receipt.get("attendance")
        if not isinstance(attendance, str) or not attendance:
            raise RuntimeError("Attendance unavailable")
        self.attendance = attendance

    def ask(self, prompt: Callable[[], str | None]) -> None:
        with self.lock:
            self.attendance = ""
            pin = prompt()
            if pin is None:
                raise RuntimeError("PIN entry cancelled")
            try:
                self.open(pin)
            finally:
                pin = ""

    def touch(self) -> None:
        with self.lock:
            if not self.attendance:
                return
            try:
                receipt = self._post("/api/v1/appliance/exousia-attendance/hold-the-current-exousia-attendance-open-by-touching-it", {
                    "attendance": self.attendance, "documentId": self.document,
                    "documentIncarnation": self.document,
                })
                if not _receipt_ok(receipt):
                    raise RuntimeError("Attendance touch refused")
            except Exception:
                self.attendance = ""
                raise


GATE = _Attendance()
