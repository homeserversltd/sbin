"""Construction and input handling for preference rows."""
from __future__ import annotations

import math
from typing import Any
from functools import partial
from ._common_slider import _LiveSlider
from ._common_values import _bool, _number
from ._common_widgets import _combo_search, _focus, _inside, _spin_keyboard, _wrap_combo_labels


class SettingsControls:
    def build_rows(self):
        for spec in self.specs:
            self.build_row(spec)

        if self.advanced_expander is not None:
            self.group.add(self.advanced_expander)

    def build_row(self, spec):
        field = spec["field"]
        add_row = self.advanced_expander.add_row if field in self.advanced_fields else self.field_groups[field].add
        self.absent_reasons[field] = spec.get("absent", "Can't be changed from Settings yet")
        kind = spec.get("kind", "entry")
        title = spec["title"]
        underline_title = bool(spec.get("underline_title"))
        if underline_title:
            title = "<u>" + self.GLib.markup_escape_text(title) + "</u>"
        signal = spec.get("signal", "")
        row, event_source, changed_signal = self.make_control(field, kind, title, spec)
        self.add_info(row, spec.get("info"))
        self.rows[field] = row
        self.set_control_sensitive(field, False)
        add_row(row)
        if kind == "choice":
            combo = self.Adw.ComboRow(title=title)
            if spec.get("wrap_labels"):
                _wrap_combo_labels(self.Gtk, combo)
            self.add_info(combo, spec.get("info"))
            _combo_search(self.Gtk, self.Gdk, combo)
            combo.set_visible(False)
            combo.set_sensitive(False)
            add_row(combo)
            self.choices[field] = {"entry": row, "combo": combo, "values": [],
                              "empty_label": spec.get("absent", "No selection"),
                              "allow_none": spec.get("allow_none", False)}
        status_row = self.Adw.ActionRow(focusable=True, activatable=False, selectable=False)
        # It can be handed focus, but must never be an arrow destination.
        status_row._settings_status_line = True
        status_row.set_visible(False)
        self.status_rows[field] = status_row
        unavailable = self.Adw.ActionRow(use_markup=underline_title,
                                         focusable=False, activatable=False, selectable=False)
        unavailable.set_title(title)
        unavailable.set_subtitle(self.absent_reasons[field])
        self.add_info(unavailable, spec.get("info"))
        if field in self.help_fields:
            self.set_labels_sensitive(unavailable, False)
        else:
            unavailable.set_sensitive(False)
        unavailable.set_visible(False)
        self.unavailable_rows[field] = unavailable
        add_row(unavailable)
        add_row(status_row)
        if signal:
            self.static_signals[field] = signal
            self.show_status(field, "Can't be changed from Settings yet", signal)
        else:
            row.set_visible(False)
            unavailable.set_subtitle("Loading settings…")
            unavailable.set_visible(True)

        on_changed = partial(self.on_changed, field)

        (event_source if event_source is not None else row).connect(changed_signal, on_changed)
        if kind == "choice":
            combo.connect("notify::selected", on_changed)
        if kind in ("entry", "choice"):
            on_entry_changed = partial(self.on_entry_changed, field)
            row.connect("changed", on_entry_changed)

    def make_control(self, field, kind, title, spec):
        event_source = None
        if kind == "action":
            row = self.Adw.ActionRow(title=title)
            event_source = self.Gtk.Button(label=spec.get("button", "Run"), valign=self.Gtk.Align.CENTER)
            self.action_buttons[field] = event_source
            row.add_suffix(event_source)
            self.getters[field] = lambda: True
            self.setters[field] = lambda value: None
            changed_signal = "clicked"
        elif kind == "switch":
            row = self.Adw.SwitchRow(title=title)
            self.getters[field] = row.get_active
            self.setters[field] = lambda value, item=row: item.set_active(_bool(value))
            changed_signal = "notify::active"
        elif kind == "spin":
            adjustment = self.Gtk.Adjustment(
                value=float(spec.get("minimum", 0.0)),
                lower=float(spec.get("minimum", 0.0)),
                upper=float(spec.get("maximum", 100.0)),
                step_increment=float(spec.get("step", 1.0)),
                page_increment=float(spec.get("page", spec.get("step", 1.0) * 10)),
                page_size=0.0,
            )
            row = self.Adw.SpinRow.new(adjustment, float(spec.get("climb", 1.0)), int(spec.get("digits", 0)))
            row.set_title(title)
            self.spin_locks[field] = _spin_keyboard(self.Gtk, self.Gdk, row)
            digits = int(spec.get("digits", 0))
            self.getters[field] = (lambda item=row: int(item.get_value())) if digits == 0 else row.get_value
            self.setters[field] = lambda value, item=row, default=float(spec.get("minimum", 0.0)): item.set_value(_number(value, default))
            changed_signal = "notify::value"
        elif kind == "slider":
            row = self.Adw.ActionRow(title=title)
            slider = _LiveSlider(self.Gtk, self.Gdk, self.GLib, spec,
                                 lambda value, key=field: self.send_slider(key, value),
                                 lambda key=field: self.refresh(key))
            self.sliders[field] = slider
            event_source = scale = slider.scale
            row.add_suffix(scale)

            set_slider = partial(self.set_slider, scale, row)

            self.setters[field] = set_slider
            changed_signal = "value-changed"
        elif kind == "program":
            # Program subtitles intentionally use markup for refusal signals.
            title_markup = title if spec.get("underline_title") else self.GLib.markup_escape_text(title)
            row, changed_signal = self.make_program_control(field, title_markup)
        elif kind == "combo":
            row, changed_signal = self.make_combo_control(field, title, spec)
        else:
            row = self.Adw.EntryRow(title=title)
            row.set_show_apply_button(True)
            self.getters[field] = row.get_text
            self.setters[field] = lambda value, item=row: item.set_text("" if value is None else str(value))
            changed_signal = "apply"
        return row, event_source, changed_signal

    def make_program_control(self, field, title):
        row = self.Adw.ComboRow(use_markup=True, title=title,
                                model=self.Gtk.StringList.new(["More programs…"]))
        data = self.programs[field] = {"row": row, "values": [self.more], "icons": [None], "offered": [], "details": {}}
        undo = self.Gtk.Button.new_from_icon_name("edit-undo-symbolic")
        undo.add_css_class("flat")
        undo.set_valign(self.Gtk.Align.CENTER)
        undo.set_tooltip_text("Use the unit's own choice")
        undo.update_property([self.Gtk.AccessibleProperty.LABEL], ["Use the unit's own choice"])
        undo.set_visible(False)
        row.add_suffix(undo)
        data["undo"] = undo

        factory_for = partial(self.factory_for, data)
        row.set_factory(factory_for())
        data["list_factory"] = factory_for()
        row.set_list_factory(data["list_factory"])
        self.getters[field] = lambda item=row, data=data: data["values"][item.get_selected()] if 0 <= item.get_selected() < len(data["values"]) else None
        self.setters[field] = lambda value, item=row, data=data: item.set_selected(data["values"].index(value) if value in data["values"] else self.Gtk.INVALID_LIST_POSITION)
        undo.connect("clicked", lambda _button, key=field: self.begin_program_mutation(key, None))
        activate_single = partial(self.activate_single, field)
        row.connect("activate", activate_single)
        click = self.Gtk.GestureClick.new()
        click.set_button(1)
        click.set_propagation_phase(self.Gtk.PropagationPhase.CAPTURE)
        click_single = partial(self.click_single, field)
        click.connect("pressed", click_single)
        row.add_controller(click)
        return row, "notify::selected"

    def make_combo_control(self, field, title, spec):
        options = spec["options"]
        typed = bool(options) and isinstance(options[0], dict)
        values = [item["value"] for item in options] if typed else [str(item) for item in options]
        labels = [item["label"] for item in options] if typed else values
        row = self.Adw.ComboRow(title=title, model=self.Gtk.StringList.new(labels))
        _combo_search(self.Gtk, self.Gdk, row)
        if hasattr(row, "set_enable_search"):
            row.set_enable_search(len(values) > 20)
        aliases = {str(key): str(value) for key, value in spec.get("aliases", {}).items()}
        get_combo = partial(self.get_combo, row, values)
        set_combo = partial(self.set_combo, row, values, aliases, list(values), list(labels), typed)
        self.getters[field] = get_combo
        self.setters[field] = set_combo
        return row, "notify::selected"

    def add_info(self, row: Any, info: Any) -> None:
        if not isinstance(info, str) or not info.strip():
            return
        label = self.Gtk.Label(label=info, wrap=True, max_width_chars=40)
        popover = self.Gtk.Popover()
        popover.set_child(label)
        button = self.Gtk.MenuButton(icon_name="help-about-symbolic", valign=self.Gtk.Align.CENTER)
        button.add_css_class("flat")
        button.set_focusable(True)
        button.set_tooltip_text(info)
        button.set_popover(popover)
        row.add_prefix(button)

    def set_slider(self, item, target, value: Any) -> None:
        adjustment = item.get_adjustment()
        number = _number(value, adjustment.get_lower())
        in_range = adjustment.get_lower() <= number <= adjustment.get_upper()
        target.set_subtitle("" if in_range else f"Current value: {number:g}")
        item.set_draw_value(in_range)
        item.set_value(number)

    def factory_for(self, data) -> Any:
        factory = self.Gtk.SignalListItemFactory()
        factory.connect("setup", self.setup_program_item)
        factory.connect("bind", partial(self.bind_program_item, data))
        return factory

    def setup_program_item(self, _factory: Any, item: Any) -> None:
        outer = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL)
        outer.append(self.Gtk.Separator(orientation=self.Gtk.Orientation.HORIZONTAL))
        box = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=12)
        box.append(self.Gtk.Image())
        box.append(self.Gtk.Label(xalign=0))
        outer.append(box)
        item.set_child(outer)

    def bind_program_item(self, data, _factory: Any, item: Any) -> None:
        outer = item.get_child()
        separator = outer.get_first_child()
        box = separator.get_next_sibling()
        image = box.get_first_child()
        label = image.get_next_sibling()
        position = item.get_position() if _factory is data.get("list_factory") else data["row"].get_selected()
        separator.set_visible(position == len(data["values"]) - 1 and position > 0 and _factory is data.get("list_factory"))
        icon = data["icons"][position] if position < len(data["icons"]) else None
        if isinstance(icon, str) and icon.startswith("/"):
            image.set_from_file(icon)
        elif isinstance(icon, str) and icon:
            image.set_from_icon_name(icon)
        else:
            image.clear()
        image.set_visible(bool(icon))
        string = item.get_item()
        label.set_label(string.get_string() if string is not None else "")

    def single_available(self, key: str) -> bool:
        return (self.state.hydrated and key not in self.pending and key not in self.readonly_signals
                and key not in self.static_signals and len(self.programs[key]["values"]) == 1)

    def activate_single(self, key, _row: Any) -> None:
        if self.single_available(key):
            self.open_more(key)

    def click_single(self, key, gesture: Any, _count: int, _x: float, _y: float) -> None:
        if self.single_available(key):
            gesture.set_state(self.Gtk.EventSequenceState.CLAIMED)
            self.open_more(key)

    def get_combo(self, item, choices) -> Any:
        index = item.get_selected()
        return choices[index] if 0 <= index < len(choices) else ""

    def set_combo(self, item, choices, names, original, original_labels, allow_unknown, value: Any) -> None:
        selected = names.get(str(value), str(value)) if not allow_unknown else value
        choices[:] = original
        names_list = list(original_labels)
        if allow_unknown and selected not in choices:
            choices.insert(0, selected)
            names_list.insert(0, str(selected))
        model = item.get_model()
        if model is None or [model.get_string(i) for i in range(model.get_n_items())] != names_list:
            item.set_model(self.Gtk.StringList.new(names_list))
        item.set_selected(choices.index(selected) if selected in choices else 0)

    def on_changed(self, selected: str, _row: Any, _param: Any = None) -> None:
        if self.state.hydrating or not (self.state.hydrated or selected in self.returned_fields):
            return
        if selected in self.pending:
            # A direct switch/pick change can bypass row activation (for
            # example by touching its suffix). Keep the value on display.
            displayed = self.getters.get(selected)
            if selected not in self.action_buttons and displayed is not None and displayed() != self.pending[selected]:
                self.state.hydrating = True
                try:
                    self.setters[selected](self.pending[selected])
                finally:
                    self.state.hydrating = False
            return
        if selected in self.static_signals or selected in self.readonly_signals:
            return
        if selected in self.sliders:
            slider = self.sliders[selected]
            if not slider.scale.is_sensitive():
                return
            if self.status_rows[selected].get_visible():
                self.state.status.pop(selected, None)
                self.show_status(selected)
            self.rows[selected].set_subtitle("")
            slider.scale.set_draw_value(True)
            slider.moved()
            return
        previous = self.state.values.get(selected)
        pick = value = self.getters[selected]()
        if selected in self.programs and value is self.more:
            self.state.hydrating = True
            try:
                self.setters[selected](previous)
            finally:
                self.state.hydrating = False
            self.open_more(selected)
            return
        choice = self.choices.get(selected)
        if choice is not None and self.rows[selected] is choice["combo"] and value is None:
            index = choice["combo"].get_selected()
            if not choice["allow_none"] or index >= len(choice["values"]):
                return
        if value == previous and selected not in self.action_buttons:
            return
        if selected in self.numeric_choices and self.rows[selected] is self.choices[selected]["entry"]:
            try:
                number = float(value)
                if not math.isfinite(number):
                    raise ValueError("not finite")
            except (ValueError, OverflowError):
                self.state.status[selected] = "Not saved"
                self.show_status(selected, "Not saved", "not a number")
                return
            value = int(number) if number.is_integer() else number
        self.state.status.pop(selected, None)
        row = self.rows[selected]
        if isinstance(row, self.Adw.ComboRow):
            focus = _focus(row)
            # The picker's popover may have unmapped while GtkRoot
            # still reports one of its children as the focus widget.
            if focus is None or (_inside(focus, row) and not focus.get_mapped()):
                row.grab_focus()
        self.pending[selected] = pick
        self.lock_editing(selected, True)
        self.show_status(selected)
        self.start_mutation(selected, value, previous)

    def on_entry_changed(self, selected, _row: Any) -> None:
        if ((self.state.hydrated or selected in self.returned_fields)
                and not self.state.hydrating and selected not in self.pending
                and selected not in self.readonly_signals):
            self.state.status.pop(selected, None)
            self.show_status(selected)

    def update_advanced_visibility(self) -> None:
        if self.advanced_expander is not None:
            self.advanced_expander.set_visible(any(self.rows[field].get_visible() or self.unavailable_rows[field].get_visible()
                                              or self.status_rows[field].get_visible() for field in self.advanced_fields))

    def reveal_row(self, field: str) -> None:
        self.rows[field].set_visible(True)
        self.unavailable_rows[field].set_visible(False)
