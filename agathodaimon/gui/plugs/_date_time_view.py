"""Date & Time controls, search and presentation."""
from __future__ import annotations

from datetime import datetime, timezone
from . import _common
from ._date_time_clock import (
    PLUG,
    _CLOCK_LABELS,
    _REFUSALS,
    _clock_text,
    _sync_status,
    _wall_text,
    _zone,
)

from . import _date_time_clock as _clock


class DateTimeView:
    def build_controls(self):
        self.page = _common._page(self.Adw, PLUG)
        group = self.Adw.PreferencesGroup()
        self.page.add(group)
        self.switches = {
            "automatic_timezone": self.Adw.SwitchRow(title="Automatic time zone", use_markup=False),
            "ntp_enabled": self.Adw.SwitchRow(title="Automatic date and time", use_markup=False),
        }
        self.zone_picker = self.Adw.ComboRow(title="Time zone", use_markup=False, enable_search=True)
        self.zone_picker.set_expression(self.Gtk.PropertyExpression.new(self.Gtk.StringObject.__gtype__, None, "string"))
        self.zone_picker.set_search_match_mode(self.Gtk.StringFilterMatchMode.SUBSTRING)
        # Adwaita supplies the filter and list; keep the search text and the filter
        # in step on Escape, and allow Enter from the search entry itself.
        self.popover = self.descendant(self.zone_picker, self.Gtk.Popover)
        self.search = self.descendant(self.popover, self.Gtk.SearchEntry) if self.popover is not None else None
        self.results = self.descendant(self.popover, self.Gtk.ListView) if self.popover is not None else None
        if self.popover is not None and self.search is not None and self.results is not None:
            keys = self.Gtk.EventControllerKey()
            keys.set_propagation_phase(self.Gtk.PropagationPhase.CAPTURE)
            keys.connect("key-pressed", self.search_escape)
            self.popover.add_controller(keys)
            self.popover.connect("map", lambda _popover: self.search.grab_focus())
            self.search.connect("activate", self.search_enter)

        self.manual = self.Adw.ActionRow(title="Date and time", use_markup=False, focusable=True)
        self.entry = self.Gtk.Entry(width_chars=21, valign=self.Gtk.Align.CENTER)
        self.entry.update_property([self.Gtk.AccessibleProperty.LABEL], ["New local date and time"])
        self.button = self.Gtk.Button(label="Set", valign=self.Gtk.Align.CENTER)
        self.manual.add_suffix(self.entry)
        self.manual.add_suffix(self.button)

        # A MenuButton keeps the current value out of the choices; a ComboRow
        # auto-selects the first item and cannot present a null value honestly.
        self.clock = self.Adw.ActionRow(title="Clock", use_markup=False)
        self.clock_button = self.Gtk.MenuButton(valign=self.Gtk.Align.CENTER, always_show_arrow=True)
        self.clock.add_suffix(self.clock_button)
        self.clock.set_activatable_widget(self.clock_button)
        clock_actions = self.Gio.SimpleActionGroup()
        self.clock_action = self.Gio.SimpleAction.new_stateful("pick", self.GLib.VariantType.new("s"), self.GLib.Variant("s", ""))
        clock_actions.add_action(self.clock_action)
        self.clock_button.insert_action_group("clock", clock_actions)

        self.controls = {
            "automatic_timezone": self.switches["automatic_timezone"],
            "timezone": self.zone_picker,
            "ntp_enabled": self.switches["ntp_enabled"],
            "local_time": self.manual,
            "time_format": self.clock,
        }
        self.alternatives = {}
        for field, row in self.controls.items():
            row.set_visible(False)
            group.add(row)
            if field != "local_time":
                # A locked control has a focusable, non-activatable twin so the
                # owner can still read and select a refusal without acting again.
                alternate = self.Adw.ActionRow(title=row.get_title(), use_markup=False, focusable=True)
                label = self.Gtk.Label(valign=self.Gtk.Align.CENTER)
                alternate.add_suffix(label)
                alternate.set_visible(False)
                group.add(alternate)
                self.alternatives[field] = (alternate, label)
        self.read_status = self.Adw.ActionRow(title="Reading date and time…", focusable=True)
        group.add(self.read_status)

    def descendant(self, widget, kind, css_class=None):
        child = widget.get_first_child()
        while child is not None:
            if isinstance(child, kind) and (not css_class or child.has_css_class(css_class)):
                return child
            found = self.descendant(child, kind, css_class)
            if found is not None:
                return found
            child = child.get_next_sibling()
        return None

    def search_enter(self, widget):
        widget.emit("search-changed")
        model = self.results.get_model()
        if model is not None and model.get_selected_item() is not None:
            self.results.emit("activate", model.get_selected())

    def search_escape(self, _controller, key, _code, _state):
        if key != self.Gdk.KEY_Escape:
            return False
        if self.search.get_text():
            self.search.set_text("")
            self.search.emit("search-changed")
            self.search.grab_focus()
        else:
            self.popover.popdown()
        return True

    def paint_subtitle(self, row, resting, message, signal):
        text = "\n".join(filter(None, (resting, message, signal)))
        if row.get_subtitle() == text:
            return
        row.set_subtitle(text)
        label = self.descendant(row, self.Gtk.Label, "subtitle")
        if label is not None:
            attributes = None
            if signal:
                attributes = self.Pango.AttrList()
                small = self.Pango.attr_scale_new(0.83)
                small.start_index = len(text.encode("utf-8")) - len(signal.encode("utf-8"))
                attributes.insert(small)
            label.set_attributes(attributes)
            label.set_selectable(bool(signal))

    def paint(self, now=None):
        self.state.painting = True
        try:
            now = now or datetime.now(timezone.utc)
            root = self.page.get_root()
            focus = root.get_focus() if root is not None else None

            display = dict(self.state.values)
            pending = _clock._pending
            busy_field = pending.field if pending is not None else None
            held_label = pending.label if pending is not None else ""
            busy = pending is not None
            if pending is not None:
                display[pending.field] = pending.value
            follows_house = self.state.values.get("automatic_timezone")
            manual_time = self.state.available and self.state.values.get("ntp_enabled") is False
            if not manual_time:
                self.state.dirty = False
            blocked = {**self.state.readonly, **self.state.locked}
            named = {}
            resting = {}
            self.state.editable.clear()
            self.paint_switches(display, named, resting, now)
            zone_key = display.get("timezone")
            zones = self.paint_zone_picker(zone_key, follows_house, busy_field, held_label, named)
            self.paint_clock_picker(display.get("time_format"), named, resting)
            self.paint_wall_time(now, zone_key, zones, follows_house, manual_time, pending, resting)
            self.paint_availability(blocked, busy)
            self.paint_rows(root, focus, named, resting, blocked, manual_time, busy_field, held_label)
        finally:
            self.state.painting = False

    def paint_switches(self, display, named, resting, now):
        for field, row in self.switches.items():
            value = display.get(field)
            row.set_active(value is True)
            if isinstance(value, bool):
                named[field] = "On" if value else "Off"
                self.state.editable.add(field)
            else:
                named[field] = "Not reported"
        resting["automatic_timezone"] = ("This device didn't report whether it follows the house."
                                          if not isinstance(self.state.values.get("automatic_timezone"), bool) else "")
        resting["ntp_enabled"] = _sync_status(self.state.values, now)

    def paint_zone_picker(self, zone_key, follows_house, busy_field, held_label, named):
        zone_options = self.state.offered.get("timezone", {})
        zone_name = "Not reported"
        if busy_field == "timezone":
            zone_name = held_label
        elif isinstance(zone_key, str) and self.state.zone is not None:
            zone_name = zone_options.get(zone_key, zone_key.replace("_", " "))
        named["timezone"] = zone_name
        zones = tuple(zone_options.items())
        if self.state.zone is not None and isinstance(zone_key, str) and zone_key not in zone_options:
            zones = ((zone_key, zone_name), *zones)
        if zones != self.state.zone_entries:
            self.state.zone_entries = zones
            self.zone_picker.set_model(self.Gtk.StringList.new([label for _, label in zones]))
        if zones:
            index = next((i for i, (key, _) in enumerate(zones) if key == zone_key), 0)
            if self.zone_picker.get_selected() != index:
                self.zone_picker.set_selected(index)
        if self.state.zone is not None and follows_house is False and len(zones) > 1:
            self.state.editable.add("timezone")
        return zones

    def paint_clock_picker(self, clock_format, named, resting):
        clock_reported = "time_format" in self.state.values
        clocks = tuple(self.state.offered.get("time_format", {}).items())
        if clocks != self.state.clock_entries:
            self.state.clock_entries = clocks
            menu = self.Gio.Menu()
            for key, name in clocks:
                item = self.Gio.MenuItem.new(name, None)
                item.set_action_and_target_value("clock.pick", self.GLib.Variant("s", key))
                menu.append_item(item)
            self.clock_button.set_menu_model(menu)
        # Empty state matches no menu target. An activation asks to save;
        # only a confirmed read changes which menu item is marked.
        marked_format = self.state.values.get("time_format") or ""
        if self.clock_action.get_state().get_string() != marked_format:
            self.clock_action.set_state(self.GLib.Variant("s", marked_format))
        clock_name = "Not set" if clock_reported else "Not reported"
        if isinstance(clock_format, str):
            clock_name = dict(clocks).get(clock_format, _CLOCK_LABELS[clock_format])
        named["time_format"] = clock_name
        if self.clock_button.get_label() != clock_name:
            self.clock_button.set_label(clock_name)
        if clock_reported and clocks:
            self.state.editable.add("time_format")
        if not clock_reported:
            resting["time_format"] = "This device didn't report its clock format."
        elif not clocks:
            resting["time_format"] = "This device doesn't offer clock formats."

    def paint_wall_time(self, now, zone_key, zones, follows_house, manual_time, pending, resting):
        busy_field = pending.field if pending is not None else None
        local = now.astimezone(self.state.zone) if self.state.zone is not None else None
        mode = self.state.values.get("time_format")
        wall = _wall_text(local, mode) if local is not None else ""
        shown_zone = _zone(zone_key) if busy_field == "timezone" else self.state.zone
        shown_time = now.astimezone(shown_zone) if shown_zone is not None else None
        zone_text = (f"Local time: {_clock_text(shown_time, mode)}" if shown_time is not None
                     else "This device didn't report a time zone.")
        if follows_house is True:
            zone_text += " · Set by your house"
        elif follows_house is not False and self.state.zone is not None:
            zone_text += " · This device didn't report how the zone is set."
        elif self.state.zone is not None and len(zones) <= 1:
            zone_text += " · No other time zones were reported."
        resting["timezone"] = zone_text
        resting["local_time"] = f"Current date and time: {wall}" if wall else "This device didn't report a time zone."
        if manual_time:
            hint = "YYYY-MM-DD HH:MM AM/PM" if mode == "12h" else "YYYY-MM-DD HH:MM"
            previous_hint = self.entry.get_placeholder_text()
            form_changed = previous_hint is not None and previous_hint != hint
            if previous_hint != hint:
                self.entry.set_placeholder_text(hint)
            if form_changed:
                self.state.dirty = False
            if local is not None:
                self.state.editable.add("local_time")
                if not self.state.dirty and (busy_field != "local_time" or form_changed) and self.entry.get_text() != wall:
                    position = self.entry.get_position()
                    anchor = self.entry.get_property("selection-bound")
                    self.entry.set_text(wall)
                    self.entry.select_region(min(anchor, len(wall)), min(position, len(wall)))
        elif pending is not None and pending.field == "local_time" and not self.state.last_read:
            # Before the new page's first read, the hand write itself
            # tells us which row was open and what was submitted there.
            self.entry.set_placeholder_text(pending.hand_hint)
            self.entry.set_text(pending.label)

    def paint_availability(self, blocked, busy):
        self.state.editable.difference_update(blocked)
        if not self.state.available:
            self.state.editable.clear()

        for field, row in self.switches.items():
            row.set_activatable(field in self.state.editable and not busy)
        self.zone_picker.set_activatable("timezone" in self.state.editable and not busy)
        self.clock.set_activatable("time_format" in self.state.editable and not busy)
        self.clock_action.set_enabled("time_format" in self.state.editable and not busy)

    def paint_rows(self, root, focus, named, resting, blocked, manual_time, busy_field, held_label):
        busy = busy_field is not None
        # Take focus from a row only if it is disappearing. Ordinary saves
        # use activatability and a dispatch gate, not widget sensitivity.
        focused_field = None
        visible_rows = {}
        if not self.state.available:
            self.read_status.set_visible(True)
        for field, row in self.controls.items():
            twin = self.alternatives.get(field)
            if self.has_focus(focus, row) or (twin is not None and self.has_focus(focus, twin[0])):
                focused_field = field
            enabled = field in self.state.editable
            signal = blocked.get(field, "") if self.state.available else ""
            message = _REFUSALS.get(signal, "This setting can't be changed on this device.") if signal else ""
            message, signal, _saved = self.state.outcomes.get(field, (message, signal, False))
            if busy_field == field:
                message, signal = "Saving…", ""
            if field == "local_time":
                visible = manual_time or (busy_field == field and not self.state.last_read)
                if not visible and self.has_focus(focus, self.manual):
                    target = visible_rows.get("ntp_enabled")
                    if target is None and not self.state.available:
                        target = self.read_status
                    if target is not None:
                        target.grab_focus()
                self.entry.set_sensitive(enabled)
                self.entry.set_editable(enabled and not busy)
                self.button.set_sensitive(enabled)
            else:
                alternate, label = self.alternatives[field]
                visible = self.state.available or field in self.state.outcomes or busy_field == field
                if not enabled and visible:
                    alternate.set_visible(True)
                    label.set_label(held_label if busy_field == field else named[field] if self.state.available else "")
                    visible_rows[field] = alternate
                alternate.set_visible(visible and not enabled)
                visible = visible and enabled
            row.set_visible(visible)
            if visible:
                visible_rows[field] = row
            if field in visible_rows:
                hide_sync = field == "ntp_enabled" and busy_field == field
                shown_text = resting.get(field, "") if self.state.available and not hide_sync else ""
                self.paint_subtitle(visible_rows[field], shown_text, message, signal)

        if focused_field is not None:
            target = visible_rows.get(focused_field)
            if target is None:
                if focused_field == "local_time":
                    target = visible_rows.get("ntp_enabled")
                if target is None and not self.state.available:
                    self.state.focus_return = focused_field
                    target = self.read_status
            if target is not None and root is not None and not self.has_focus(root.get_focus(), target):
                target.grab_focus()
        elif self.state.available and self.has_focus(focus, self.read_status) and self.state.focus_return is not None:
            target = visible_rows.get(self.state.focus_return) or visible_rows.get("ntp_enabled")
            if target is not None:
                target.grab_focus()
            self.state.focus_return = None
        self.read_status.set_visible(not self.state.available)

    def has_focus(self, current, widget):
        return current is not None and (current == widget or current.is_ancestor(widget))
