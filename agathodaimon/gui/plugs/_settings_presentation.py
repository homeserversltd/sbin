"""Preference row status, sensitivity and focus."""
from __future__ import annotations

from typing import Any
from ._common_values import _SWAY_ONLY_REASON, _SWAY_ONLY_SIGNALS
from ._common_widgets import _children_of_type, _focus, _inside


class SettingsPresentation:
    def selectable_subtitle(self, widget: Any) -> None:
        child = widget.get_first_child()
        while child is not None:
            if isinstance(child, self.Gtk.Label) and child.has_css_class("subtitle"):
                child.set_selectable(True)
                child.add_css_class("dim-label")
            self.selectable_subtitle(child)
            child = child.get_next_sibling()

    def show_status(self, field: str, message: str="", signal: str="") -> None:
        status = self.status_rows[field]
        visible = bool(message) and (self.rows[field].get_visible() or self.unavailable_rows[field].get_visible())
        if not visible and _inside(_focus(self.group), status):
            self.focus_field(field, allow_status=False)
        status.set_title(message)
        status.set_subtitle(self.GLib.markup_escape_text(signal))
        status.set_visible(visible)
        if signal:
            self.selectable_subtitle(status)

    def show_readonly(self, field: str, signal: str) -> None:
        self.state.status.pop(field, None)
        if signal in _SWAY_ONLY_SIGNALS:
            self.show_status(field, _SWAY_ONLY_REASON)
        else:
            self.show_status(field, "Can't be changed from Settings yet", signal)

    def set_labels_sensitive(self, row: Any, enabled: bool) -> None:
        # A parent made insensitive disables its help button too. Disable
        # the native setting labels separately where help is still useful.
        for label in _children_of_type(row, self.Gtk.Label):
            if label.has_css_class("title") or label.has_css_class("subtitle"):
                label.set_sensitive(enabled)

    def set_control_sensitive(self, field: str, enabled: bool) -> None:
        # Keep a slider's info button available when its value is read-only.
        if field in self.sliders:
            self.sliders[field].scale.set_sensitive(enabled)
            self.rows[field].set_focusable(enabled)
            self.rows[field].set_sensitive(enabled or field in self.help_fields)
            if field in self.help_fields:
                self.set_labels_sensitive(self.rows[field], enabled)
        else:
            self.rows[field].set_sensitive(enabled)

    def lock_editing(self, field: str, locked: bool) -> None:
        # Lock the action, not the focus widget. Buttons use the pending
        # dispatch guard; sliders have their own in-flight coalescer.
        if field in self.spin_locks:
            self.spin_locks[field](locked)
            return
        choice = self.choices.get(field)
        for row in (choice["entry"], choice["combo"]) if choice else (self.rows[field],):
            if isinstance(row, self.Adw.ComboRow):
                model = row.get_model()
                minimum = 0 if field in self.programs else 1
                row.set_activatable(not locked and model is not None and model.get_n_items() > minimum)
            elif isinstance(row, self.Adw.SwitchRow):
                row.set_activatable(not locked)
            elif isinstance(row, self.Gtk.Editable):
                row.set_editable(not locked)

    def field_at(self, focus: Any) -> str | None:
        return next((field for field, row in self.rows.items()
                     if any(_inside(focus, candidate) for candidate in (row, self.unavailable_rows[field], self.status_rows[field]))), None)

    def try_focus(self, widget: Any) -> bool:
        return widget.get_mapped() and widget.is_sensitive() and widget.grab_focus()

    def focus_control(self, field: str) -> bool:
        if field in self.sliders:
            return self.try_focus(self.sliders[field].scale)
        return self.try_focus(self.action_buttons.get(field, self.rows[field]))

    def focus_field(self, field: str, *, allow_status: bool=True) -> bool:
        if self.focus_control(field) or (allow_status and self.try_focus(self.status_rows[field])):
            return True
        # Use the closest working field in row order, preferring below on a tie.
        order = list(self.rows)
        position = order.index(field)
        for distance in range(1, len(order)):
            for index in (position + distance, position - distance):
                if 0 <= index < len(order):
                    neighbor = order[index]
                    if neighbor not in self.pending and self.focus_control(neighbor):
                        return True
        # A combined page or a page with a manager may have working rows in
        # an adjacent group even when none of this group's controls can act.
        groups = list(_children_of_type(self.page, self.Adw.PreferencesGroup))
        if self.group in groups:
            position = groups.index(self.group)
            for distance in range(1, len(groups)):
                for index, direction in ((position + distance, self.Gtk.DirectionType.TAB_FORWARD),
                                         (position - distance, self.Gtk.DirectionType.TAB_BACKWARD)):
                    if 0 <= index < len(groups) and groups[index].get_mapped() and groups[index].child_focus(direction):
                        return True
        return False

    def clear_saved(self, field: str, generation: int) -> bool:
        if self.status_generation.get(field) == generation and self.state.status.get(field) == "Saved":
            self.state.status.pop(field, None)
            self.show_status(field)
        return False

    def show_saved(self, field: str) -> None:
        self.state.status[field] = "Saved"
        self.show_status(field, "Saved")
        self.GLib.timeout_add_seconds(3, self.clear_saved, field, self.status_generation[field])
