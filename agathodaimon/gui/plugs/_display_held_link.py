"""Present the owner-controlled HDMI link without owning its boot files."""
from __future__ import annotations

import json
import re
from typing import Any

from . import _common_requests
from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common import _background, _connect_row_navigation, _receipt_ok, _refusal_signal, _settings_request
from ._common_requests import _HTTPRefusal

_READ = "/api/v1/settings/display/hdmi-hold/read"
_HOLD = "/api/v1/settings/display/hdmi-hold/hold"
_RELEASE = "/api/v1/settings/display/hdmi-hold/release"
_REBUILD_TIMEOUT = 1860
_CONNECTOR = re.compile(r"HDMI-[A-Za-z0-9]+-[0-9]+")


def _held_link_view(observed: dict[str, Any]) -> tuple[bool, bool, str, str | None]:
    """Project the observed boot and next-boot state into one switch."""
    eligible = []
    for item in observed.get("connectors", []):
        if not isinstance(item, dict):
            continue
        name, size = item.get("connector"), item.get("edid_size")
        if (isinstance(name, str) and _CONNECTOR.fullmatch(name)
                and item.get("status") == "connected"
                and isinstance(size, int) and not isinstance(size, bool) and size > 0):
            eligible.append(name)
    target = eligible[0] if eligible else None
    now = observed.get("held_now") is True
    next_boot = observed.get("held_next_boot") is True
    files = observed.get("files")
    drop_in = files.get("drop_in") if isinstance(files, dict) else None
    next_connector = drop_in.get("connector") if isinstance(drop_in, dict) else None
    now_connector = observed.get("held_now_connector")
    now_name = now_connector if isinstance(now_connector, str) and now_connector else "this HDMI link"
    next_name = next_connector if isinstance(next_connector, str) and next_connector else "this HDMI link"

    if now and next_boot:
        if now_name != next_name and next_name != "this HDMI link":
            subtitle = f"Held on {now_name}. After restart, will hold {next_name} instead."
        else:
            subtitle = f"Held on {now_name}. Keeps HDMI video and audio active when the TV is off."
        return True, True, subtitle, target
    if next_boot:
        return True, True, f"Pending restart — will hold {next_name} on next boot.", target
    if now:
        subtitle = f"Pending restart — {now_name} hold will release on next boot."
        if target is None:
            subtitle += " Connect an HDMI display to hold the link again."
        return False, bool(target), subtitle, target
    if target:
        return False, True, "Keeps HDMI video and audio active when the TV is off, starting after the next restart.", target
    return False, False, "Plug in an HDMI display to capture its EDID before holding the link.", None


class _MissingDoor(RuntimeError):
    pass


def _read_held_link() -> dict[str, Any]:
    status, _headers, raw = _common_requests._local_request(
        _READ, method="POST", body=b"{}",
        headers={"Content-Type": "application/json", **GATE.headers()}, timeout=30,
    )
    if status == 404:
        raise _MissingDoor("HDMI link door is unavailable")
    if not 200 <= status < 300:
        raise RuntimeError("HDMI link state is unavailable")
    receipt = json.loads(raw)
    if not isinstance(receipt, dict):
        raise RuntimeError("HDMI link state is unavailable")
    if "route-not-found" in _refusal_signal(receipt):
        raise _MissingDoor("HDMI link door is unavailable")
    observed = receipt.get("observed")
    if (not _receipt_ok(receipt) or not isinstance(observed, dict)
            or not isinstance(observed.get("held_now"), bool)
            or not isinstance(observed.get("held_next_boot"), bool)
            or not isinstance(observed.get("connectors"), list)):
        raise RuntimeError("HDMI link state is unavailable")
    return observed


class _HeldLink:
    def __init__(self, page: Any, Adw: Any, Gtk: Any, GLib: Any, GObject: Any,
                 headless: bool | None) -> None:
        self.GLib = GLib
        self.headless = headless
        self.note = ""
        self.locked = False
        self.group = Adw.PreferencesGroup()
        self.row = Adw.SwitchRow(title="Hold HDMI link", use_markup=False, sensitive=False)
        self.group.add(self.row)
        self.group.set_visible(False)
        page.add(self.group)
        _connect_row_navigation(self.row, Gtk, Adw, GObject)
        self.busy = False
        self.updating = False
        self.pending = False
        self.confirmed: dict[str, Any] | None = None
        self.row.connect("notify::active", self.toggled)
        _background(self.GLib, _read_held_link, self.read_finished)

    def set_active(self, active: bool) -> None:
        self.updating = True
        try:
            self.row.set_active(active)
        finally:
            self.updating = False

    def set_headless(self, headless: bool) -> None:
        self.headless = headless
        if self.confirmed is not None and not self.busy:
            self.show(self.confirmed, self.note, locked=self.locked)

    def show(self, observed: dict[str, Any], note: str = "", *, locked: bool = False) -> None:
        active, sensitive, subtitle, _target = _held_link_view(observed)
        self.confirmed = observed
        self.note, self.locked = note, locked
        if not active and self.headless is not False:
            sensitive = False
            if self.headless is True:
                subtitle += " Connect an active display to change this setting."
            else:
                subtitle += " Display state could not be confirmed."
        self.set_active(active)
        self.row.set_subtitle(f"{note} {subtitle}" if note else subtitle)
        self.row.set_sensitive(sensitive and not locked)
        self.group.set_visible(True)

    def read_finished(self, observed: dict[str, Any] | None, error: str | None) -> bool:
        if error or observed is None:
            self.group.set_visible(False)
        else:
            self.show(observed)
        return False

    def toggled(self, row: Any, _param: Any) -> None:
        if self.updating:
            return
        if self.busy:
            self.set_active(self.pending)
            return
        if self.confirmed is None:
            self.set_active(False)
            return
        active, sensitive, _subtitle, target = _held_link_view(self.confirmed)
        desired = row.get_active()
        if not row.is_sensitive() or not sensitive or desired == active:
            self.set_active(active)
            return
        self.busy = True
        self.pending = desired
        self.row.set_activatable(False)
        self.row.set_subtitle("Updating boot configuration...")
        _background(self.GLib, lambda: self.write_and_read(desired, target), self.write_finished)

    def write_and_read(self, desired: bool, target: str | None) -> tuple[str, dict[str, Any] | None]:
        path = _HOLD if desired else _RELEASE
        payload = {"connector": target} if desired and target else {}
        outcome = "uncertain"
        try:
            stale_attendance = GATE.attendance
            receipt = _settings_request(path, payload, timeout=_REBUILD_TIMEOUT)
            if not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS:
                if GATE.reopen_inline(self.row, stale_attendance=stale_attendance):
                    receipt = _settings_request(path, payload, timeout=_REBUILD_TIMEOUT)
                else:
                    outcome = "cancelled"
            if outcome != "cancelled":
                outcome = "saved" if _receipt_ok(receipt) else "refused"
        except _HTTPRefusal:
            outcome = "refused"
        except Exception:
            # A lost reply can still land; do not replay or claim a refusal.
            outcome = "uncertain"
        try:
            observed = _read_held_link()
        except _MissingDoor:
            return "missing", None
        except Exception:
            observed = None
        return outcome, observed

    def write_finished(self, result: tuple[str, dict[str, Any] | None] | None, error: str | None) -> bool:
        self.busy = False
        self.row.set_activatable(True)
        outcome, observed = result if result is not None and not error else ("uncertain", None)
        if outcome == "missing":
            self.confirmed = None
            self.group.set_visible(False)
            return False
        if observed is None:
            if self.confirmed is not None:
                note = ("PIN was not confirmed." if outcome == "cancelled" else
                        "The change was not accepted." if outcome == "refused" else
                        "The change could not be confirmed. Close and reopen Settings to check it.")
                self.show(self.confirmed, note, locked=True)
            return False
        if outcome == "cancelled":
            self.show(observed, "PIN was not confirmed.")
        elif outcome == "refused":
            self.show(observed, "The change was not accepted.")
        elif outcome == "uncertain":
            self.show(observed, "The change could not be confirmed. Close and reopen Settings to check it.", locked=True)
        elif _held_link_view(observed)[0] != self.pending:
            self.show(observed, "The device did not keep this change.")
        else:
            self.show(observed)
        return False


def add_held_link(page: Any, Adw: Any, Gtk: Any, GLib: Any, GObject: Any,
                  headless: bool | None) -> _HeldLink:
    return _HeldLink(page, Adw, Gtk, GLib, GObject, headless)
