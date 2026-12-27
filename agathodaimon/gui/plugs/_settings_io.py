"""Preference reads, write confirmation and program selection."""
from __future__ import annotations

import math
from typing import Any
from functools import partial
from ._common_requests import (
    _HTTPRefusal,
    _background,
    _read_settings,
    _receipt_ok,
    _refusal_signal,
    _settings_request,
    _signal,
    _write_settings,
)
from ._common_values import _LOST_REPLY_RECHECK_MS, _SWAY_ONLY_SIGNALS, _UNCONFIRMED, _number
from ._common_widgets import _children_of_type, _connect_row_navigation, _focus, _inside


class SettingsIO:
    def resolve_lost_reply(self, field: str, actual: Any, *, writable: bool) -> bool:
        attempt = self.lost_replies.get(field)
        if attempt is None:
            return False
        wanted, signal = attempt
        confirmed = field not in self.action_buttons and actual is not None and actual == wanted
        settled = confirmed or field in self.late_reads
        slider = self.sliders.get(field)
        if slider:
            if not settled or actual is None:
                if writable:
                    # The first mismatch is not a verdict on the owner's pick.
                    self.show_status(field)
                return True
            owned = slider.pending or slider.held
            pick = slider.wire_value(slider.scale.get_value())
            # Owner input can choose the same number as the lost attempt.
            follow_up = writable and owned and pick != actual
            if not owned:
                self.setters[field](self.state.values[field])
            if writable:
                self.state.values[field] = actual
            self.lost_replies.pop(field)
            self.late_reads.discard(field)
            slider.reconciled(follow_up)
            if writable:
                if confirmed and not follow_up:
                    self.show_saved(field)
                elif owned:
                    self.show_status(field)
                else:
                    self.show_status(field, _UNCONFIRMED, signal)
            return True
        if settled:
            self.lost_replies.pop(field)
            self.late_reads.discard(field)
            self.pending.pop(field, None)
            self.lock_editing(field, False)
        elif writable:
            # Paint what the first GET actually saw, but keep new input on
            # this field gated until the bounded late read has had its turn.
            self.pending[field] = self.getters[field]()
            self.lock_editing(field, True)
        if writable and confirmed:
            self.show_saved(field)
        elif writable or not (field in self.readonly_signals or field in self.static_signals):
            self.show_status(field, _UNCONFIRMED, signal)
        return True

    def apply_values(self, values: dict[str, Any], options: dict[str, Any], readonly: dict[str, Any], saved: set[str]) -> None:
        focus = _focus(self.group)
        field_with_focus = self.field_at(focus)
        previously_readonly = set(self.readonly_signals)
        self.readonly_signals.clear()
        self.readonly_signals.update((field, signal) for field, signal in readonly.items()
                                if field in self.rows and isinstance(signal, str) and signal)
        self.state.hydrating = True
        try:
            self.apply_program_options(values, options)
            self.apply_choice_options(values, options)
            for field, row in self.rows.items():
                self.apply_setting_value(field, row, values.get(field), previously_readonly, saved)
        finally:
            self.state.hydrating = False
        self.update_advanced_visibility()
        self.group.set_visible(self.read_error.get_visible() or any(row.get_visible() for row in self.rows.values())
                          or any(row.get_visible() for row in self.unavailable_rows.values())
                          or any(row.get_visible() for row in self.status_rows.values()))
        if field_with_focus is not None and (not focus.get_mapped() or not focus.is_sensitive()):
            self.focus_field(field_with_focus)

    def apply_program_options(self, values, options) -> None:
        details = self.state.details
        for field, data in self.programs.items():
            if field in self.pending and field not in self.lost_replies:
                continue
            raw = options.get(field)
            offered = [item for item in raw if isinstance(item, dict) and isinstance(item.get("value"), str) and isinstance(item.get("label"), str)] if isinstance(raw, list) else []
            detail = details.get(field) if isinstance(details.get(field), dict) else {}
            value = values.get(field)
            entries = list(offered)
            if value is not None and not any(item["value"] == value for item in entries):
                entries.insert(0, {"value": value, "label": detail.get("name") or "", "icon": detail.get("icon")})
            data["offered"], data["details"] = offered, detail
            data["values"] = [item["value"] for item in entries] + [self.more]
            data["icons"] = [item.get("icon") for item in entries] + [None]
            data["row"].set_model(self.Gtk.StringList.new([item["label"] for item in entries] + ["More programs…"]))
            # Adwaita's current-item list exposes the underlying selection.
            # Permit no current program instead of auto-selecting the sentinel.
            for view in _children_of_type(data["row"], self.Gtk.ListView):
                model = view.get_model()
                if isinstance(model, self.Gtk.NoSelection):
                    filtered = model.get_model()
                    if isinstance(filtered, self.Gtk.SelectionFilterModel):
                        selection = filtered.get_model()
                        if isinstance(selection, self.Gtk.SingleSelection):
                            selection.set_autoselect(False)
                            selection.set_can_unselect(True)
            data["row"].set_activatable(True)
            fallback = detail.get("fell_back_from")
            if isinstance(fallback, dict) and fallback.get("value") and detail.get("name"):
                removed = fallback.get("label") or "the program you chose"
                subtitle = self.GLib.markup_escape_text(f'{detail["name"]}, because {removed} was removed')
            elif detail.get("agrees") is False and isinstance(detail.get("differs"), int) and detail["differs"] > 0:
                subtitle = "Some formats open in another program"
            elif not offered and value is None:
                subtitle = self.program_specs[field].get("none", "")
            else:
                subtitle = ""
            data["row"].set_subtitle(subtitle)
            data["undo"].set_visible(bool(detail.get("own")))
        if self.reset_group is not None:
            self.reset_group.set_visible(any(data["details"].get("own") for data in self.programs.values()))

    def apply_choice_options(self, values, options) -> None:
        for field, choice in self.choices.items():
            if field in self.pending and field not in self.lost_replies:
                continue
            raw = options.get(field)
            offered = [item for item in raw if isinstance(item, dict) and "value" in item and isinstance(item.get("label"), str)] if isinstance(raw, list) else []
            entry, combo = choice["entry"], choice["combo"]
            if offered or choice["allow_none"]:
                offered_values = [item["value"] for item in offered]
                labels = [item["label"] for item in offered]
                value = values.get(field)
                if None not in offered_values and (value is None or choice["allow_none"]):
                    offered_values.insert(0, None)
                    labels.insert(0, choice["empty_label"])
                if value not in offered_values:
                    offered_values.insert(0, value)
                    labels.insert(0, str(value))
                choice["values"] = offered_values
                if labels != choice.get("labels"):
                    combo.set_model(self.Gtk.StringList.new(labels))
                    choice["labels"] = labels
                if hasattr(combo, "set_enable_search"):
                    combo.set_enable_search(len(offered) > 20)
                entry.set_visible(False)
                self.rows[field] = combo
                self.getters[field] = lambda item=combo, data=choice: data["values"][item.get_selected()] if 0 <= item.get_selected() < len(data["values"]) else None
                self.setters[field] = lambda value, item=combo, data=choice: item.set_selected(data["values"].index(value) if value in data["values"] else self.Gtk.INVALID_LIST_POSITION)
            else:
                combo.set_visible(False)
                self.rows[field] = entry
                self.getters[field] = entry.get_text
                self.setters[field] = lambda value, item=entry: item.set_text("" if value is None else str(value))

    def apply_setting_value(self, field, row, value, previously_readonly, saved) -> None:
        if field in self.pending and field not in self.lost_replies:
            self.reveal_row(field)
            self.set_control_sensitive(field, True)
            self.show_status(field, "Saving…")
            return
        slider = self.sliders.get(field)
        readonly_signal = self.readonly_signals.get(field)
        if slider and value is not None:
            number = _number(value, math.nan)
            value = number if math.isfinite(number) else None
        lost_slider = slider is not None and field in self.lost_replies
        if lost_slider:
            # A read can take focus away. Preserve an owner's hold
            # even if it did not generate a value-changed signal.
            slider.pending |= slider.held
        if slider and slider.protected and not readonly_signal and not lost_slider:
            # A prior bad read may have hidden the slider. Recover
            # its visibility without hydrating over the held value.
            self.reveal_row(field)
            self.set_control_sensitive(field, field not in self.static_signals)
            if field in self.slider_reads:
                slider.readback_pending = True
            return
        slider_read = field in self.slider_reads
        self.slider_reads.discard(field)
        writing_slider = bool(slider and slider.in_flight and not lost_slider)
        defer_value = bool(slider and readonly_signal and (slider.held or writing_slider))
        if slider and readonly_signal:
            if not lost_slider:
                slider.discard()
            slider.dragging = False
            slider.held_keys.clear()
        available = (field in self.programs or field in self.action_buttons or value is not None
                     or (field in self.choices and row is self.choices[field]["combo"]))
        hide_absent = field in self.hidden_absent_fields and not available and not readonly_signal and field not in self.static_signals
        show_unavailable = not available and (field not in self.static_signals or bool(readonly_signal)) and not hide_absent
        row.set_visible(not show_unavailable and not hide_absent)
        self.unavailable_rows[field].set_visible(show_unavailable)
        if hide_absent:
            self.show_status(field)
        if show_unavailable:
            self.unavailable_rows[field].set_subtitle("" if readonly_signal else self.absent_reasons[field])
            if not readonly_signal:
                self.show_status(field)
        previous = self.state.values.get(field)
        if available and (not defer_value or lost_slider):
            # A lost slider write still needs the body's value, but
            # its resolver decides whether that value may move the knob.
            if not lost_slider:
                self.setters[field](value)
            self.state.values[field] = value if slider or field in self.programs else self.getters[field]()
        actual = slider.wire_value(value) if slider is not None and value is not None else value
        if readonly_signal:
            self.show_readonly(field, readonly_signal)
            self.set_control_sensitive(field, False)
            self.resolve_lost_reply(field, actual, writable=False)
            if slider and defer_value and not writing_slider and not lost_slider:
                self.GLib.idle_add(self.refresh)
            return
        if field in self.static_signals:
            signal = self.static_signals[field]
            if signal in _SWAY_ONLY_SIGNALS:
                self.show_readonly(field, signal)
            else:
                self.show_status(field, "Can't be changed from Settings yet", signal)
            self.set_control_sensitive(field, False)
            self.resolve_lost_reply(field, actual, writable=False)
        elif not available:
            self.set_control_sensitive(field, False)
            self.resolve_lost_reply(field, actual, writable=False)
        else:
            self.set_control_sensitive(field, True)
            if field in previously_readonly:
                self.show_status(field)
            if not self.resolve_lost_reply(field, actual, writable=True) and (field in saved or slider_read):
                if slider and slider.wire_value(self.state.values[field]) != previous:
                    self.show_status(field, "Not saved", "settings-readback-mismatch")
                else:
                    self.show_saved(field)

    def update_group_visibility(self) -> None:
        visible = {self.group} if self.read_error.get_visible() else set()
        for field, row in self.rows.items():
            if row.get_visible() or self.unavailable_rows[field].get_visible() or self.status_rows[field].get_visible():
                visible.add(self.group if field in self.advanced_fields else self.field_groups[field])
        for group in self.groups.values():
            group.set_visible(group in visible)

    def fail_read(self, signal: str, settled: set[str]) -> bool:
        if self.group_description is not None:
            self.group.set_description("")
        focus = _focus(self.group)
        for field in self.lost_replies.keys() & self.sliders.keys():
            slider = self.sliders[field]
            slider.pending |= slider.held
        self.state.hydrated = False
        self.returned_fields.clear()
        self.read_error.set_subtitle(self.GLib.markup_escape_text(signal))
        self.read_error.set_activatable(True)
        self.read_error.set_visible(True)
        self.group.set_visible(True)
        self.selectable_subtitle(self.read_error)
        if any(_inside(focus, group) for group in self.groups.values()) and not _inside(focus, self.read_error):
            self.read_focus_field = self.field_at(focus)
            self.read_error.grab_focus()
        for field, row in self.rows.items():
            row.set_visible(False)
            self.show_status(field)
            self.unavailable_rows[field].set_visible(False)
            self.set_control_sensitive(field, False)
        # A write can have returned without a usable confirming read. Keep
        # just its own row visible, but don't enable an unconfirmed value.
        for field in settled:
            self.reveal_row(field)
            if field not in self.sliders or field not in self.lost_replies:
                self.show_status(field, _UNCONFIRMED, signal)
        self.update_advanced_visibility()
        self.update_group_visibility()
        return False

    def finish_read(self, generation: int, receipt: dict[str, Any] | None, error: str | None) -> bool:
        if generation != self.state.read_generation:
            return False
        # One fresh GET can follow multiple successful PATCHes. A superseded
        # GET leaves their rows pending for the newer read's completion.
        for field in self.awaiting_read:
            if field in self.pending and field not in self.lost_replies:
                self.pending.pop(field)
                self.lock_editing(field, False)
        settled = self.awaiting_read | self.slider_reads | self.lost_replies.keys()
        if error is not None or receipt is None or not _receipt_ok(receipt) or not isinstance(receipt.get("values"), dict):
            return self.fail_read(error or (_refusal_signal(receipt) if receipt is not None else "") or "Settings read refused", settled)
        options = receipt.get("options")
        readonly = receipt.get("readonly")
        self.state.details = receipt.get("details") if isinstance(receipt.get("details"), dict) else {}
        self.state.applications = receipt.get("applications") if isinstance(receipt.get("applications"), list) else []
        try:
            self.apply_values(receipt["values"], options if isinstance(options, dict) else {},
                         readonly if isinstance(readonly, dict) else {}, self.awaiting_read - self.lost_replies.keys())
            if self.group_description is not None:
                desc = self.group_description(receipt) or ""
                self.group.set_description(self.GLib.markup_escape_text(desc))
        except Exception:
            return self.fail_read("The system service returned an invalid response", settled)
        self.awaiting_read.clear()
        self.returned_fields.clear()
        self.state.hydrated = True
        if _inside(_focus(self.group), self.read_error):
            if self.read_focus_field is None or not self.focus_field(self.read_focus_field):
                any(self.focus_field(field) for field in self.rows)
        self.read_focus_field = None
        self.read_error.set_visible(False)
        self.update_group_visibility()
        if self.on_read is not None:
            self.on_read(receipt)
        self.next_reset()
        return False

    def read_door(self) -> dict[str, Any]:
        return _read_settings(self.family, self.required_route)

    def refresh(self, message_field: str | None=None) -> bool:
        if message_field is not None:
            self.slider_reads.add(message_field)
        self.state.read_generation += 1
        generation = self.state.read_generation
        self.read_error.set_activatable(False)
        _background(self.GLib, self.read_door, lambda receipt, error: self.finish_read(generation, receipt, error))
        return False

    def send_slider(self, field: str, value: int | float) -> bool:
        previous = self.state.values.get(field)
        if field in self.static_signals or field in self.readonly_signals or field in self.lost_replies or value == previous:
            return False
        self.slider_reads.discard(field)
        self.start_mutation(field, value, previous)
        return True

    def recheck_lost_reply(self, field: str, attempt: tuple[Any, str]) -> bool:
        if self.lost_replies.get(field) is attempt:
            self.late_reads.add(field)
            self.refresh()
        return False

    def finish_mutation(self, field: str, value: Any, previous: Any, receipt: dict[str, Any] | None, error: str | None, http_refusal: str) -> bool:
        slider = self.sliders.get(field)
        if receipt is not None and _receipt_ok(receipt):
            if slider:
                if field in self.readonly_signals:
                    slider.complete(False)
                    self.refresh()
                else:
                    self.state.values[field] = value
                    slider.complete(True)
                return False
            self.awaiting_read.add(field)
            self.refresh()
            return False
        refusal = _refusal_signal(receipt) if receipt is not None else http_refusal
        staff_signal = _signal(receipt) if receipt is not None else ""
        if (error != "settings-worker-start-failed" and not refusal and not staff_signal
                and (receipt is None or receipt.get("ok") is not False)):
            # A missing verdict is not a refusal: the device may have saved
            # the change. Read it back, never send the write again.
            attempt = self.lost_replies[field] = (value, error or "")
            if slider:
                # Keep the coalescer's write slot occupied until the read
                # decides this attempt, without gating the owner's motion.
                slider.readback_pending = False
            self.refresh()
            self.GLib.timeout_add(_LOST_REPLY_RECHECK_MS, self.recheck_lost_reply, field, attempt)
            return False
        signal = error or refusal or staff_signal or "Setting refused"
        sway_only = signal in _SWAY_ONLY_SIGNALS or staff_signal in _SWAY_ONLY_SIGNALS
        if slider:
            slider.complete(False)
        else:
            self.pending.pop(field)
            self.lock_editing(field, False)
        self.state.hydrating = True
        try:
            self.setters[field](previous)
            if not self.unavailable_rows[field].get_visible():
                # A definite refusal leaves the last confirmed pick intact.
                # Restore just this field if the group read still has failed.
                self.reveal_row(field)
            if sway_only:
                self.static_signals[field] = staff_signal if staff_signal in _SWAY_ONLY_SIGNALS else signal
                self.show_readonly(field, self.static_signals[field])
            else:
                sentence = next((text for prefix, text in self.program_specs.get(field, {}).get("refusal_sentences", {}).items() if signal.startswith(prefix)), "")
                self.show_status(field, "Not saved", signal if not sentence else "")
                if sentence:
                    self.rows[field].set_subtitle(self.GLib.markup_escape_text(sentence) + "\n<small>" + self.GLib.markup_escape_text(signal) + "</small>")
                    self.selectable_subtitle(self.rows[field])
                standing = staff_signal or refusal
                if standing.startswith(("unsupported:", "privilege:")):
                    self.static_signals[field] = standing
            if slider and field in self.static_signals:
                slider.dragging = False
            enabled = (not self.unavailable_rows[field].get_visible()
                       and field not in self.static_signals and field not in self.readonly_signals)
            if enabled and not self.state.hydrated:
                self.returned_fields.add(field)
            if _inside(_focus(self.group), self.rows[field]):
                self.try_focus(self.status_rows[field])
            self.set_control_sensitive(field, enabled)
        finally:
            self.state.hydrating = False
        self.next_reset()
        return False

    def start_mutation(self, field: str, value: Any, previous: Any, add_request: dict[str, Any] | None=None) -> None:
        _background(self.GLib, partial(self.write_setting, add_request, field, value), partial(self.complete_write, field, previous, value))

    def write_setting(self, add_request, field, value) -> tuple[dict[str, Any] | None, str]:
        from ._attendance import ATTENDANCE_REFUSALS, GATE

        try:
            stale_attendance = GATE.attendance
            receipt = self.send_setting(add_request, field, value)
            if (not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS
                    and GATE.reopen_inline(self.page, stale_attendance=stale_attendance)):
                receipt = self.send_setting(add_request, field, value)
            return receipt, ""
        except _HTTPRefusal as refusal:
            return None, str(refusal)

    def send_setting(self, add_request, field, value) -> dict[str, Any]:
        door = next((spec.get("door") for spec in self.specs if spec["field"] == field), None)
        if add_request is not None:
            return _settings_request(f'/api/v1/settings/{self.family}/add', add_request)
        return _write_settings(self.family, field, value, door, self.mutation_method,
                               action=field in self.action_buttons)

    def complete_write(self, field, previous, value, result: tuple[dict[str, Any] | None, str] | None, error: str | None) -> bool:
        receipt, refusal = result if result is not None else (None, "")
        return self.finish_mutation(field, value, previous, receipt, error, refusal)

    def begin_program_mutation(self, field: str, value: Any, add_request: dict[str, Any] | None=None) -> None:
        if field in self.pending or field in self.readonly_signals or field in self.static_signals:
            return
        previous = self.state.values.get(field)
        self.status_generation[field] += 1
        self.state.status.pop(field, None)
        self.pending[field] = value
        self.lock_editing(field, True)
        self.show_status(field, "Saving…")
        self.start_mutation(field, value, previous, add_request)

    def open_more(self, field: str) -> None:
        data = self.programs[field]
        self.show_status(field, "Looking for programs…")
        _background(self.GLib, self.read_door, partial(self.finish_program_read, data, field))

    def finish_program_read(self, data, field, receipt: dict[str, Any] | None, error: str | None) -> bool:
        self.show_status(field)
        current = self.state.values.get(field)
        if error is None and receipt is not None and _receipt_ok(receipt) and isinstance(receipt.get("applications"), list):
            self.state.applications = receipt["applications"]
        if error is None and receipt is not None and _receipt_ok(receipt) and isinstance(receipt.get("values"), dict):
            current = receipt["values"].get(field, current)
        if error is None and receipt is not None and _receipt_ok(receipt) and self.on_read is not None:
            self.on_read(receipt)
        try:
            from ._program_sheet import open_program_sheet
            open_program_sheet(data["row"], title=self.program_specs[field]["sheet_title"], field=field,
                               applications=self.state.applications, current=current,
                               on_pick=lambda value: self.begin_program_mutation(field, value),
                               on_add=lambda request: self.begin_program_mutation(field, None, request))
        except ImportError:
            self.show_status(field, "Couldn't open the program chooser.")
        return False

    def next_reset(self) -> None:
        if self.reset_queue and not self.pending and not self.awaiting_read and not self.lost_replies:
            self.begin_program_mutation(self.reset_queue.pop(0), None)

    def confirm_reset(self, _row: Any) -> None:
        dialog = self.Adw.AlertDialog(heading="Reset all default programs?")
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("reset", "Reset all")
        dialog.set_response_appearance("reset", self.Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self.respond_reset)
        dialog.present(self.page)

    def respond_reset(self, _dialog: Any, response: str) -> None:
        if response == "reset":
            self.reset_queue[:] = [field for field, data in self.programs.items() if data["details"].get("own")]
            self.next_reset()

    def build_reset_control(self):
        if self.programs:
            self.reset_group = self.Adw.PreferencesGroup()
            reset_row = self.Adw.ButtonRow(title="Reset all")
            self.reset_group.add(reset_row)
            self.reset_group.set_visible(False)
            self.page.add(self.reset_group)
            self.page._settings_reset_group = self.reset_group
            _connect_row_navigation(reset_row, self.Gtk, self.Adw, self.GObject)
            reset_row.connect("activated", self.confirm_reset)
