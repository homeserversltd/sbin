"""Recent runs, ledger paging and the schedule editor."""
from __future__ import annotations

from typing import Any
from ._common import _background, _receipt_ok, _settings_request
from functools import partial
from ._harmonia_updates_doors import (
    HISTORY_DOOR,
    LEDGER_DOOR,
    SCHEDULE_DOOR,
    _attended_request,
    _has_history,
)
from ._harmonia_updates_format import (
    _calendar_expression,
    _calendar_label,
    _duration,
    _format_failure_copy_text,
    _local_time,
    _normalise_history,
    _parse_calendar,
    _receipt_error,
    _text,
)


class UpdatesHistory:
    def render_history(self) -> None:
        self.clear(self.history_box)
        if not self.state.history_ready:
            self.append_message(
                self.history_box,
                self.state.history_error or "Update history unavailable.",
                error=True,
            )
            return
        if not self.state.history:
            self.append_message(self.history_box, "No update runs are recorded.")
            return
        selected = self.selected_history_module()
        runs = [run for run in self.state.history if selected is None or selected in run["updated"]
                or any(failure["module"] == selected for failure in run["failures"])]
        if not runs:
            self.append_message(self.history_box, "No update runs match this module.")
        for run in runs:
            frame, card = self.make_card()
            outcome = run["outcome"]
            title_text = {"ok": "Update completed", "failed": "Update failed", None: "Outcome unavailable"}[outcome]
            header = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=12)
            title_label = self.Gtk.Label(label=title_text, hexpand=True, xalign=0, wrap=True)
            title_label.add_css_class("title-4")
            title_label.add_css_class(
                "success" if outcome == "ok" else "error" if outcome == "failed" else "dim-label"
            )
            header.append(title_label)
            time_label = self.Gtk.Label(
                label=_local_time(run["finished_at"]), xalign=1, halign=self.Gtk.Align.END, valign=self.Gtk.Align.CENTER,
            )
            time_label.add_css_class("dim-label")
            time_label.add_css_class("caption")
            time_label.add_css_class("numeric")
            header.append(time_label)
            card.append(header)

            duration = run["duration_ms"]
            module_count = run["module_count"]
            updated_count = run["updated_count"]
            details = [f"took {_duration(duration)}" if duration is not None else "Duration unavailable"]
            details.append(f"{module_count} modules" if module_count is not None else "Module count unavailable")
            details.append(f"{updated_count} updated" if updated_count is not None else "Updated count unavailable")
            details_label = self.Gtk.Label(label=" · ".join(details), xalign=0, wrap=True)
            details_label.add_css_class("dim-label")
            card.append(details_label)

            if run["updated"] or run["updated_more"]:
                changed = ", ".join(run["updated"])
                if run["updated_more"]:
                    changed += f" (+{run['updated_more']} more)" if changed else f"(+{run['updated_more']} more)"
                card.append(self.Gtk.Label(label=f"Updated: {changed}", xalign=0, wrap=True))

            if outcome == "failed" and not run["failures"]:
                self.append_message(card, "No failure signal was returned.", error=True)
            for failure in run["failures"]:
                failure_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
                failure_content = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
                self.append_failure_diagnostics(failure_content, failure)
                failure_row.append(failure_content)
                copy_button = self.Gtk.Button(label="Copy", valign=self.Gtk.Align.CENTER)
                clipboard_text = _format_failure_copy_text(run.get("finished_at"), failure)
                copy_button.connect("clicked", self.copy_failure, clipboard_text)
                failure_row.append(copy_button)
                card.append(failure_row)
            self.history_box.append(frame)

    def selected_history_module(self) -> str | None:
        selected = self.history_filter.get_selected()
        return self.history_module_ids[selected - 1] if 0 < selected <= len(self.history_module_ids) else None

    def sync_history_filter(self) -> None:
        known = {item["id"] for item in self.state.modules}
        for run in self.state.history:
            known.update(module for module in run["updated"] if module)
            known.update(failure["module"] for failure in run["failures"] if failure["module"])
        modules = sorted(known)
        if modules == self.history_module_ids:
            return
        selected = self.selected_history_module()
        self.history_module_ids = modules
        with self.history_filter.handler_block(self.history_filter_handler):
            self.history_filter.set_model(self.Gtk.StringList.new(["All modules", *modules]))
            self.history_filter.set_selected(modules.index(selected) + 1 if selected in modules else 0)
        if selected is not None and selected not in modules:
            self.render_history()

    def copy_failure(self, _button: Any, text: str) -> None:
        display = _button.get_display()
        if display is not None:
            display.get_clipboard().set(text)

    def render_schedule(self) -> None:
        calendar = self.state.schedule
        label = _calendar_label(calendar) if isinstance(calendar, str) else (self.state.schedule_error or "Reading schedule…")
        if isinstance(calendar, str) and label and self.state.timer_known and not self.state.timer_enabled:
            if label.startswith(("Every ", "Monthly ")):
                label = label[0].lower() + label[1:]
            label = "Off · would run " + label
        self.schedule_row.set_subtitle(self.GLib.markup_escape_text(label))
        self.schedule_row.set_sensitive(isinstance(calendar, str) and not self.state.schedule_busy)

    def finish_schedule(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["schedule"] or not self.state.alive:
            return False
        if not error and isinstance(receipt, dict) and _receipt_ok(receipt) and _text(receipt.get("calendar")):
            self.state.schedule = receipt["calendar"]
            self.state.schedule_error = ""
        else:
            self.state.schedule = None
            self.state.schedule_error = error or _receipt_error(receipt, "Update schedule unavailable.")
        self.render_schedule()
        return False

    def schedule_changed(self, *_args: Any) -> None:
        preset = self.preset_picker.get_selected()
        self.weekday_row.set_visible(preset == 2)
        self.day_row.set_visible(preset == 3)
        self.time_row.set_visible(preset != 0)
        calendar = _calendar_expression(preset, self.weekday_picker.get_selected(), self.day_picker.get_value_as_int(),
                                        self.hour_picker.get_value_as_int(), self.minute_picker.get_value_as_int())
        self.schedule_summary.set_text(_calendar_label(calendar))

    def open_schedule(self, _row: Any) -> None:
        if not self.state.alive or self.state.schedule_busy or self.schedule_dialog.get_parent() is not None:
            return
        parsed = _parse_calendar(self.state.schedule or "") or (0, 0, 1, 3, 0)
        preset, weekday, day, hour, minute = parsed
        self.preset_picker.set_selected(preset)
        self.weekday_picker.set_selected(weekday)
        self.day_picker.set_value(day)
        self.hour_picker.set_value(hour)
        self.minute_picker.set_value(minute)
        self.schedule_feedback.set_text("")
        self.schedule_changed()
        self.schedule_dialog.present(self.stack)

    def save_schedule(self, _button: Any) -> None:
        if self.state.schedule_busy:
            return
        calendar = _calendar_expression(self.preset_picker.get_selected(), self.weekday_picker.get_selected(),
                                        self.day_picker.get_value_as_int(), self.hour_picker.get_value_as_int(),
                                        self.minute_picker.get_value_as_int())
        self.state.schedule_busy = True
        self.schedule_dialog.set_can_close(False)
        self.schedule_cancel.set_sensitive(False)
        self.reads["schedule"] += 1
        generation = self.reads["schedule"]
        self.schedule_save.set_sensitive(False)
        self.schedule_feedback.set_text("Saving schedule…")
        self.render_schedule()
        _background(self.GLib, lambda: _attended_request(SCHEDULE_DOOR, {"calendar": calendar},
                                                    lambda: self.prompt_pin(partial(self.schedule_is_current, generation)), flat=True), partial(self.finish_schedule_save, calendar, generation))

    def schedule_is_current(self, generation) -> bool:
        return self.state.alive and generation == self.reads["schedule"]

    def finish_schedule_save(self, calendar, generation, receipt: Any, error: str | None) -> bool:
        if not self.schedule_is_current(generation):
            return False
        if error or not isinstance(receipt, dict) or not _receipt_ok(receipt):
            self.state.schedule_busy = False
            self.schedule_dialog.set_can_close(True)
            self.schedule_cancel.set_sensitive(True)
            self.schedule_save.set_sensitive(True)
            self.schedule_feedback.set_text(error or _receipt_error(receipt, "Schedule change refused."))
            self.render_schedule()
            return False
        self.schedule_feedback.set_text("Confirming schedule…")
        _background(self.GLib, lambda: _settings_request(SCHEDULE_DOOR, {}), partial(self.confirm_schedule_save, calendar, generation))
        return False

    def confirm_schedule_save(self, calendar, generation, observed: Any, read_error: str | None) -> bool:
        if not self.schedule_is_current(generation):
            return False
        self.state.schedule_busy = False
        self.schedule_dialog.set_can_close(True)
        self.schedule_cancel.set_sensitive(True)
        self.schedule_save.set_sensitive(True)
        if (not read_error and isinstance(observed, dict) and _receipt_ok(observed)
                and observed.get("calendar") == calendar):
            self.state.schedule = calendar
            self.state.schedule_error = ""
            self.schedule_dialog.close()
        else:
            self.schedule_feedback.set_text("Could not confirm the schedule.")
        self.render_schedule()
        return False

    def request_ledger(self, offset: int) -> None:
        if not self.state.alive or self.state.ledger_busy or self.history_dialog.get_parent() is None:
            return
        self.state.ledger_busy = True
        self.reads["ledger"] += 1
        generation = self.reads["ledger"]
        self.clear(self.ledger_box)
        self.append_message(self.ledger_box, "Reading ledger…")
        self.ledger_previous.set_sensitive(False)
        self.ledger_next.set_sensitive(False)
        self.ledger_refresh.set_sensitive(False)
        _background(self.GLib, lambda: _attended_request(LEDGER_DOOR, {"organ": "harmonia", "offset": offset, "limit": 20},
                                                    lambda: self.prompt_pin(partial(self.ledger_is_current, generation)), flat=True), partial(self.finish_ledger, generation, offset))

    def ledger_is_current(self, generation) -> bool:
        return (self.state.alive and generation == self.reads["ledger"] and self.history_dialog.get_parent() is not None
                and self.history_views.get_visible_child_name() == "ledger")

    def finish_ledger(self, generation, offset, receipt: Any, error: str | None) -> bool:
        if not self.ledger_is_current(generation):
            return False
        self.state.ledger_busy = False
        self.clear(self.ledger_box)
        self.ledger_refresh.set_sensitive(True)
        if (error or not isinstance(receipt, dict) or not _receipt_ok(receipt)
                or not isinstance(receipt.get("rows"), list)
                or type(receipt.get("total_lines")) is not int or receipt["total_lines"] < 0):
            self.append_message(self.ledger_box, error or _receipt_error(receipt, "Ledger unavailable."), error=True)
            return False
        if any(not isinstance(item, dict) or
               (item.get("signal") is not None and not isinstance(item.get("signal"), str))
               for item in receipt["rows"]):
            self.append_message(self.ledger_box, "Ledger returned an invalid entry.", error=True)
            return False
        total = receipt["total_lines"]
        if offset > 0 and offset >= total:
            # The ledger can shrink between page requests. Re-read the
            # last extant page instead of displaying a nonexistent page.
            self.request_ledger(((total - 1) // 20) * 20 if total else 0)
            return False
        self.state.ledger_offset = offset
        self.state.ledger_total = total
        pages = max(1, (total + 19) // 20)
        self.ledger_page_label.set_text(f"Page {offset // 20 + 1} of {pages} ({total} entries)")
        self.ledger_previous.set_sensitive(offset > 0)
        self.ledger_next.set_sensitive(offset + 20 < total)
        if not receipt["rows"]:
            self.append_message(self.ledger_box, "No ledger entries recorded.")
        for item in receipt["rows"]:
            frame, body = self.make_card()
            head = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=12)
            title = " · ".join(filter(None, (_text(item.get("target")), _text(item.get("verb"))))) or "Deed"
            title_label = self.Gtk.Label(label=title, xalign=0, wrap=True, hexpand=True)
            title_label.add_css_class("title-4")
            head.append(title_label)
            time_label = self.Gtk.Label(label=_local_time(item.get("at")), xalign=1)
            time_label.add_css_class("dim-label")
            head.append(time_label)
            body.append(head)
            outcome = _text(item.get("outcome")) or "unknown"
            outcome_label = self.Gtk.Label(label=outcome, xalign=0)
            outcome_label.add_css_class("success" if outcome in ("ok", "success", "changed") else "error" if outcome in ("failed", "error") else "dim-label")
            body.append(outcome_label)
            meta = []
            if kind := _text(item.get("kind")):
                meta.append(kind)
            duration = item.get("duration_ms")
            if type(duration) is int and duration >= 0:
                meta.append(_duration(duration))
            if meta:
                self.append_message(body, " · ".join(meta))
            signal = _text(item.get("signal"))
            if signal and signal != "none":
                row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
                label = self.Gtk.Label(label=signal, xalign=0, wrap=True, selectable=True, hexpand=True)
                row.append(label)
                copy = self.Gtk.Button(label="Copy")
                copy.connect("clicked", self.copy_failure, signal)
                row.append(copy)
                body.append(row)
            elif item.get("trouble") or outcome in ("failed", "error"):
                copy = self.Gtk.Button(label="Copy", halign=self.Gtk.Align.START)
                copy.connect("clicked", self.copy_failure, f"{title} · {outcome}")
                body.append(copy)
            self.ledger_box.append(frame)
        return False

    def finish_history(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["history"] or not self.state.alive:
            return False
        previous = (self.state.history_ready, self.state.history_error, self.state.history)
        self.state.history_ready = False
        self.state.history_error = ""
        if error:
            self.state.history_error = error
        elif not _has_history(receipt):
            self.state.history_error = _receipt_error(receipt, "Update history unavailable.")
        else:
            runs = _normalise_history(receipt["runs"])
            if runs is None:
                self.state.history_error = "Update history response was invalid."
            else:
                self.state.history = runs[:10]
                self.state.history_ready = True
        if previous != (self.state.history_ready, self.state.history_error, self.state.history):
            self.sync_history_filter()
            self.render_history()
        self._refresh_headline()
        return False

    def open_history(self, _button: Any) -> None:
        if self.state.alive and self.history_dialog.get_parent() is None:
            self.history_views.set_visible_child_name("recent")
            self.history_dialog.present(self.stack)
            self.request_read("history", HISTORY_DOOR, self.finish_history)

    def history_view_changed(self, *_args: Any) -> None:
        if self.history_views.get_visible_child_name() == "ledger":
            self.request_ledger(0)
        else:
            self.reads["ledger"] += 1
            self.state.ledger_busy = False
