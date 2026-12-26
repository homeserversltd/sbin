"""Date & Time reads, edits, sync polling and page lifecycle."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo
from functools import partial
from dataclasses import dataclass, field
from ._date_time_clock import (
    _STANDING,
    _TIME_SET,
    _Write,
    _choices,
    _finish_save,
    _hold_hand_notice,
    _parse_wall,
    _read_values,
    _request,
    _take_hand_notice,
)
from ._date_time_view import DateTimeView

from . import _date_time_clock as _clock


@dataclass
class DateTimeViewState:
    values: dict[str, Any] = field(default_factory=dict)
    offered: dict[str, dict[str, str]] = field(default_factory=dict)
    readonly: dict[str, str] = field(default_factory=dict)
    locked: dict[str, str] = field(default_factory=dict)
    outcomes: dict[str, tuple[str, str, bool]] = field(default_factory=dict)
    editable: set[str] = field(default_factory=set)
    zone: ZoneInfo | None = None
    zone_entries: tuple[tuple[str, str], ...] = ()
    clock_entries: tuple[tuple[str, str], ...] = ()
    focus_return: str | None = None
    dirty: bool = False
    painting: bool = False
    reading: bool = False
    available: bool = False
    recheck_lost: bool = False
    revision: int = 0
    minute_source: int = 0
    sync_source: int = 0
    last_read: float = 0.0


class DateTimeController(DateTimeView,):
    def build(self):
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango
        self.Adw = Adw
        self.GLib = GLib
        self.Gdk = Gdk
        self.Gio = Gio
        self.Gtk = Gtk
        self.Pango = Pango

        self.build_controls()
        self.initialize_view()
        self.listener = self.write_finished
        return self.connect_page()

    def initialize_view(self):
        self.state = DateTimeViewState()

    def connect_page(self):
        for field, row in self.switches.items():
            row.connect("notify::active", self.switch_changed, field)
        self.zone_picker.connect("notify::selected", self.zone_changed)
        self.clock_action.connect("activate", self.clock_chosen)
        self.clock_button.connect("notify::active", self.clock_opened)
        self.entry.connect("changed", self.entry_changed)
        self.entry.connect("activate", self.set_time)
        self.button.connect("clicked", self.set_time)
        self.page.connect("map", self.shown)
        self.page.connect("unmap", self.unmapped)
        return self.page

    def hydrate(self, reply):
        self.state.last_read = time.monotonic()
        # Today's older reply still reports the zone and NTP switch. Missing
        # optional fields get their own reasons, not guesses at current values.
        self.state.values, self.state.zone = _read_values(reply)
        self.state.available = bool(self.state.values)
        self.read_status.set_title("Couldn't read date and time settings.")
        if not self.state.available:
            self.state.offered, self.state.readonly = {}, {}
            # A minute retry can fail while a save's failure is still being
            # read. Keep its timer, but don't show old successes as current.
            for field, notice in tuple(self.state.outcomes.items()):
                if notice[2]:
                    del self.state.outcomes[field]
            return
        options = reply.get("options")
        self.state.offered = {field: _choices(options, field) for field in ("timezone", "time_format")} if isinstance(options, dict) else {}
        reasons = reply.get("readonly")
        self.state.readonly = ({field: signal for field, signal in reasons.items() if isinstance(signal, str) and signal}
                    if isinstance(reasons, dict) else {})
        if self.state.values.get("ntp_enabled") is not False:
            self.state.outcomes.pop("local_time", None)
        if _clock._write_listener is self.listener and self.page.get_mapped():
            self.hand_outcome()

    def background(self, work, complete):
        started = False
        try:
            threading.Thread(target=partial(self.run_background, complete, work), daemon=True).start()
            started = True
        except Exception:
            pass
        finally:
            if not started:
                complete(None)

    def run_background(self, complete, work):
        result = None
        try:
            result = work()
        except Exception:
            pass
        finally:
            self.GLib.idle_add(complete, result)

    def refresh(self, *, on_show=False):
        if self.state.reading or (_clock._pending is not None and not on_show) or not self.page.get_mapped():
            return False
        self.state.reading = True
        started = self.state.revision

        self.background(_request, partial(self.finish_refresh, started))
        return True

    def finish_refresh(self, started, reply):
        if self.state.revision == started:
            self.state.reading = False
            self.hydrate(reply or {})
            self.resume_probe()
            self.paint()
        return self.GLib.SOURCE_REMOVE

    def outcome(self, field, message, signal="", saved=False):
        notice = (message, signal, saved)
        self.state.outcomes[field] = notice

        self.GLib.timeout_add(3000 if saved else 8000, partial(self.dismiss_outcome, field, notice))

    def dismiss_outcome(self, field, notice):
        if self.state.outcomes.get(field) is notice:
            del self.state.outcomes[field]
            self.paint()
        return self.GLib.SOURCE_REMOVE

    def hand_outcome(self, notice=None):
        enabled = self.state.values.get("ntp_enabled")
        if not isinstance(enabled, bool):
            if notice is not None:
                _hold_hand_notice(self.GLib, notice)
            return
        if notice is None:
            notice = _take_hand_notice(self.GLib)
        if notice is not None:
            message, signal, saved = notice
            field = "ntp_enabled" if enabled else "local_time"
            self.outcome(field, _TIME_SET if enabled and saved else message, signal, saved)

    def can_probe(self):
        return (self.page.get_mapped() and self.state.available and time.monotonic() < _clock._sync_until
                and self.state.values.get("ntp_enabled") is True and self.state.values.get("ntp_synchronized") is not True)

    def probe_sync(self):
        if not self.can_probe():
            self.state.sync_source = 0
            return self.GLib.SOURCE_REMOVE
        self.refresh()
        return self.GLib.SOURCE_CONTINUE

    def stop_probe(self):
        if self.state.sync_source:
            self.GLib.source_remove(self.state.sync_source)
            self.state.sync_source = 0

    def resume_probe(self):
        if self.page.get_mapped() and (self.state.values.get("ntp_enabled") is False or self.state.values.get("ntp_synchronized") is True):
            _clock._sync_until = 0.0
        if not self.can_probe():
            self.stop_probe()
        elif not self.state.sync_source:
            self.state.sync_source = self.GLib.timeout_add(15_000, self.probe_sync)

    def can_save(self, field):
        return not self.state.painting and _clock._pending is None and field in self.state.editable and self.page.get_mapped()

    def write_finished(self, field, reply, notice, lost_reply, restart_probe):
        # A show read may have started while this write was still pending.
        self.state.revision += 1
        self.state.reading = False
        self.hydrate(reply)
        _message, signal, saved = notice
        self.state.recheck_lost = self.state.recheck_lost or lost_reply
        if signal in _STANDING:
            self.state.locked[field] = signal
        if saved and field == "local_time":
            self.state.dirty = False
        if field == "local_time":
            self.hand_outcome(notice)
        else:
            self.outcome(field, *notice)
        if restart_probe:
            self.stop_probe()
        self.resume_probe()
        self.paint()

    def save(self, field, value):
        if not self.can_save(field):
            return
        self.state.revision += 1  # Ignore a refresh that began before this write.
        self.state.reading = False
        if field == "local_time":
            label = self.entry.get_text() or ""
        elif field in self.switches:
            label = "On" if value else "Off"
        elif field == "timezone":
            label = self.state.offered.get(field, {}).get(value, value.replace("_", " "))
        else:
            label = self.state.offered[field][value]
        hand_hint = self.entry.get_placeholder_text() if field == "local_time" else None
        attempt = _clock._pending = _Write(field, value, label or "", hand_hint)
        self.state.outcomes.pop(field, None)
        self.paint()

        self.background(partial(self.write_then_read, field, value), lambda result: _finish_save(self.GLib, attempt, result))

    def write_then_read(self, field, value):
        patch = _request("PATCH", {field: value})
        reply = _request()
        return patch, reply, datetime.now(timezone.utc)

    def switch_changed(self, row, _param, field):
        if self.state.painting or (row.get_active() == self.state.values.get(field) and _clock._pending is None):
            return
        if self.can_save(field):
            self.save(field, row.get_active())
        else:
            self.paint()

    def zone_changed(self, row, _param):
        index = row.get_selected()
        if self.state.painting or index >= len(self.state.zone_entries):
            return
        value, _ = self.state.zone_entries[index]
        if self.can_save("timezone") and value != self.state.values.get("timezone"):
            # The popover can unmap while GtkRoot still points at its search
            # entry. Return keyboard focus to the visible picker before saving.
            root = row.get_root()
            focus = root.get_focus() if root is not None else None
            if root is not None and (focus is None or (focus != row and focus.is_ancestor(row))):
                row.grab_focus()
            self.save("timezone", value)
        elif _clock._pending is not None:
            self.paint()

    def clock_chosen(self, _action, parameter):
        value = parameter.get_string()
        if value in self.state.offered.get("time_format", {}) and value != self.state.values.get("time_format"):
            self.save("time_format", value)

    def clock_opened(self, widget, _param):
        if widget.get_active() and not self.can_save("time_format"):
            widget.popdown()

    def entry_changed(self, _entry):
        if not self.state.painting:
            self.state.dirty = True

    def set_time(self, _widget):
        if not self.can_save("local_time"):
            return
        mode = self.state.values.get("time_format")
        try:
            value = _parse_wall(self.entry.get_text(), mode)
        except ValueError:
            example = "2026-11-23 04:30 PM" if mode == "12h" else "2026-11-23 16:30"
            self.outcome("local_time", f"Enter a date and time like {example}.")
            self.paint()
            return
        self.save("local_time", value)

    def minute(self, *, on_show=False):
        now = datetime.now(timezone.utc)
        # Re-arm before painting or reading. The local minute tick is not a GET.
        self.state.minute_source = self.GLib.timeout_add(60_000 - now.second * 1000 - now.microsecond // 1000, self.minute)
        self.paint(now)
        if on_show:
            self.refresh(on_show=True)
        elif self.state.recheck_lost or not self.state.available or time.monotonic() - self.state.last_read >= 600:
            if self.refresh():
                self.state.recheck_lost = False
        return self.GLib.SOURCE_REMOVE

    def shown(self, _page):
        _clock._write_listener = self.listener
        self.minute(on_show=True)

    def unmapped(self, _page):
        if _clock._write_listener is self.listener:
            _clock._write_listener = None
        self.state.dirty = False  # The submitted value may travel, but this draft cannot.
        if self.state.minute_source:
            self.GLib.source_remove(self.state.minute_source)
            self.state.minute_source = 0
        self.stop_probe()
