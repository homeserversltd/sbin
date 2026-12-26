"""Updates pane, transport dispatch, and lifecycle coordination."""
from __future__ import annotations

import threading
from typing import Any, Callable
from ._attendance import GATE
from dataclasses import dataclass, field
from ._harmonia_updates_doors import (
    HEADLINE_DOOR,
    HISTORY_DOOR,
    INTERACTABLES_DOOR,
    MODULES_DOOR,
    SCHEDULE_DOOR,
    STATUS_DOOR,
    TIMER_DOOR,
    TIMER_TOGGLE_DOOR,
    _attended_request,
    _read_door,
    _toggle_timer,
)
from ._harmonia_updates_history import UpdatesHistory
from ._harmonia_updates_interactables import UpdatesInteractables
from ._harmonia_updates_modules import UpdatesModules
from ._harmonia_updates_status import UpdatesStatus
from ._harmonia_updates_view import UpdatesView


@dataclass
class UpdatesViewState:
    alive: bool = True
    status_ready: bool = False
    status_error: str = ''
    timer_known: bool = False
    timer_enabled: bool = False
    timer_busy: bool = False
    timer_pending: Any = None
    timer_message: str = 'Checking…'
    schedule: Any = None
    schedule_error: str = ''
    schedule_busy: bool = False
    ledger_offset: int = 0
    ledger_total: int = 0
    ledger_busy: bool = False
    safe_modules: Any = None
    safe_mode_pending: Any = None
    safe_mode_read_error: str = ''
    safe_mode_feedback: Any = None
    modules_ready: bool = False
    modules_error: str = ''
    modules: list[Any] = field(default_factory=list)
    module_sequence: int = 0
    module_pending: dict[str, Any] = field(default_factory=dict)
    module_errors: dict[str, Any] = field(default_factory=dict)
    interactables_ready: bool = False
    interactables_error: str = ''
    interactables: list[Any] = field(default_factory=list)
    agree_sequence: int = 0
    agree_busy: dict[str, Any] = field(default_factory=dict)
    agree_messages: dict[str, Any] = field(default_factory=dict)
    history_ready: bool = False
    history_error: str = ''
    history: list[Any] = field(default_factory=list)
    headline: Any = None
    check_busy: bool = False
    check_sequence: int = 0
    update_busy: bool = False
    update_sequence: int = 0
    update_clock_source: Any = None
    update_poll_source: Any = None
    refresh_source: Any = None
    max_id: Any = None
    max_rendered: Any = None
    max_buttons: dict[str, Any] = field(default_factory=dict)
    action_focus: list[Any] = field(default_factory=list)


class HarmoniaUpdatesController(UpdatesView, UpdatesStatus, UpdatesModules, UpdatesInteractables, UpdatesHistory):
    def build(self):
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, GLib, Gtk, Pango
        self.Adw = Adw
        self.GLib = GLib
        self.Gdk = Gdk
        self.Gtk = Gtk
        self.Pango = Pango

        self.reads = {name: 0 for name in (
            "status", "timer", "safe_mode", "modules", "interactables", "history", "headline", "schedule", "ledger",
        )}
        self.state = UpdatesViewState()
        from ._harmonia_updates_diff_preview import DiffPreview
        self.diff_preview_type = DiffPreview
        column = self.build_stack()
        self.build_dialogs()
        self.build_status_card(column)
        self.build_settings_rows(column)
        self.build_module_dialog()
        self.build_history_dialog()
        self.build_schedule_dialog()
        return self.connect_page()

    def connect_page(self):
        for widget in (self.stack,):
            key_controller = self.Gtk.EventControllerKey.new()
            key_controller.set_propagation_phase(self.Gtk.PropagationPhase.CAPTURE)
            key_controller.connect("key-pressed", self.on_key)
            widget.add_controller(key_controller)
        self.timer_switch.connect("state-set", self.toggle_timer)
        self.safe_mode_handler = self.safe_mode_switch.connect("state-set", self.toggle_safe_mode, "harmonia")
        self.modules_safe_handler = self.modules_safe_switch.connect("state-set", self.toggle_safe_mode, "harmonia")
        self.check_button.connect("clicked", self.check_updates)
        self.update_button.connect("clicked", self.update_now)
        self.modules_button.connect("activated", self.open_modules)
        self.history_button.connect("activated", self.open_history)
        for button in self.outcome_buttons:
            button.connect("clicked", self.open_history)
        self.history_filter_handler = self.history_filter.connect("notify::selected", lambda *_args: self.render_history())
        self.silenced_button.connect("activated", self.open_dialog, self.silenced_dialog)
        self.schedule_row.connect("activated", self.open_schedule)
        for widget, signal in ((self.preset_picker, "notify::selected"), (self.weekday_picker, "notify::selected"),
                               (self.day_picker, "value-changed"), (self.hour_picker, "value-changed"),
                               (self.minute_picker, "value-changed")):
            widget.connect(signal, self.schedule_changed)
        self.schedule_cancel.connect("clicked", lambda _button: self.schedule_dialog.close())
        self.schedule_save.connect("clicked", self.save_schedule)
        self.history_views.connect("notify::visible-child-name", self.history_view_changed)
        self.ledger_previous.connect("clicked", lambda _button: self.request_ledger(max(0, self.state.ledger_offset - 20)))
        self.ledger_next.connect("clicked", lambda _button: self.request_ledger(self.state.ledger_offset + 20))
        self.ledger_refresh.connect("clicked", lambda _button: self.request_ledger(self.state.ledger_offset))
        self.stack.connect("map", self.on_map)
        self.stack.connect("unmap", self.on_unmap)

        self.render_status()
        self.render_timer()
        self.render_safe_modes()
        self.render_modules()
        self.render_pending()
        self.render_history()
        self.refresh_all()
        return self.stack

    def post_to_ui(self, callback: Callable[..., bool], *args: Any) -> None:
        try:
            self.GLib.idle_add(callback, *args)
        except RuntimeError:
            return

    def read_door(self, path: str, callback: Callable[..., bool], *args: Any) -> None:
        try:
            receipt = _read_door(path)
            self.post_to_ui(callback, receipt, None, *args)
        except Exception as error:  # transport failures remain visible in the pane
            self.post_to_ui(callback, None, str(error), *args)

    def mutate_door(self, path: str, payload: dict[str, Any] | None, callback: Callable[..., bool], *args: Any) -> None:
        try:
            if path == TIMER_TOGGLE_DOOR:
                receipt = _toggle_timer(payload, self.prompt_pin)
            else:
                receipt = _attended_request(path, payload, self.prompt_pin)
            self.post_to_ui(callback, receipt, None, *args)
        except Exception as error:  # transport failures remain visible in the pane
            self.post_to_ui(callback, None, str(error), *args)

    def prompt_pin(self, current: Callable[[], bool] | None=None) -> str | None:
        return GATE.prompt_pin(self.stack, "Enter your PIN to continue.", current=current)

    def request_read(self, name: str, path: str, callback: Callable[..., bool]) -> None:
        self.reads[name] += 1
        generation = self.reads[name]
        threading.Thread(
            target=self.read_door,
            args=(path, callback, generation),
            daemon=True,
        ).start()

    def request_timer(self) -> None:
        if self.state.timer_busy:
            return
        self.request_read("timer", TIMER_DOOR, self.finish_timer)

    def request_headline(self) -> None:
        self.request_read("headline", HEADLINE_DOOR, self.finish_headline)

    def refresh_status(self) -> None:
        if not self.state.alive:
            return
        self.request_read("status", STATUS_DOOR, self.finish_status)
        self.request_read("interactables", INTERACTABLES_DOOR, self.finish_interactables)
        self.request_headline()
        self.request_timer()
        if not self.state.schedule_busy:
            self.request_read("schedule", SCHEDULE_DOOR, self.finish_schedule)

    def refresh_all(self) -> None:
        if not self.state.alive:
            return
        self.refresh_status()
        self.request_read("modules", MODULES_DOOR, self.finish_modules)
        self.request_read("history", HISTORY_DOOR, self.finish_history)
        self.request_safe_mode()

    def open_dialog(self, _button: Any, dialog: Any) -> None:
        if dialog.get_parent() is None:
            dialog.present(self.stack)

    def show_updates(self, _row: Any) -> None:
        button = self.state.max_buttons.get(self.state.max_id)
        self.state.max_id = None
        self.state.max_rendered = None
        self.stack.set_visible_child_name("updates")
        if button is not None:
            button.grab_focus()

    def on_key(self, _controller: Any, keyval: int, _keycode: int, _state: Any) -> bool:
        if keyval == self.Gdk.KEY_Escape and self.stack.get_visible_child_name() == "diff":
            self.show_updates(None)
            return True
        if self.stack.get_visible_child_name() == "updates" and keyval in (self.Gdk.KEY_Tab, self.Gdk.KEY_ISO_Left_Tab):
            blocked = (self.Gdk.ModifierType.CONTROL_MASK | self.Gdk.ModifierType.ALT_MASK |
                       self.Gdk.ModifierType.SUPER_MASK | self.Gdk.ModifierType.META_MASK |
                       self.Gdk.ModifierType.HYPER_MASK)
            if _state & blocked:
                return False
            root = self.stack.get_root()
            focus = root.get_focus() if root is not None else None
            targets = [*self.outcome_buttons, self.update_button, self.check_button, self.timer_switch, self.schedule_row,
                       self.safe_info, self.safe_mode_switch, *self.state.action_focus, self.modules_button,
                       self.history_button, self.silenced_button]
            targets = [widget for widget in targets if widget.get_mapped()
                       and widget.get_focusable() and widget.is_sensitive()]
            current = focus
            while current is not None and current not in targets:
                current = current.get_parent()
            if current is not None:
                index = targets.index(current)
                reverse = keyval == self.Gdk.KEY_ISO_Left_Tab or bool(_state & self.Gdk.ModifierType.SHIFT_MASK)
                next_index = index - 1 if reverse else index + 1
                if 0 <= next_index < len(targets):
                    return bool(targets[next_index].grab_focus())
        return False

    def on_unmap(self, widget: Any) -> None:
        if not self.state.alive:
            return
        self.state.alive = False
        self.Gtk.StyleContext.remove_provider_for_display(widget.get_display(), self.breaker_style)
        self.state.check_sequence += 1
        self.state.update_sequence += 1
        if self.state.check_busy:
            self.state.check_busy = False
            self.render_update_buttons()
            self.show_update_message("")
        if self.state.update_busy:
            self.release_update_button()
            self.show_update_message("")
        for popup in (self.comparison_dialog, self.modules_dialog, self.history_dialog, self.silenced_dialog, self.schedule_dialog):
            if popup.get_parent() is not None:
                popup.force_close()
        if self.state.refresh_source is not None:
            self.GLib.source_remove(self.state.refresh_source)
            self.state.refresh_source = None
        for name in self.reads:
            self.reads[name] += 1
        self.state.schedule_busy = False
        self.state.ledger_busy = False
        self.schedule_save.set_sensitive(True)
        self.schedule_cancel.set_sensitive(True)
        self.schedule_dialog.set_can_close(True)

    def periodic_refresh(self) -> bool:
        if not self.state.alive:
            self.state.refresh_source = None
            return False
        # Dialog data is read at entry and on explicit actions, not on the status timer.
        self.refresh_status()
        return True

    def on_map(self, widget: Any) -> None:
        self.state.alive = True
        self.Gtk.StyleContext.add_provider_for_display(widget.get_display(), self.breaker_style, self.Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if self.state.refresh_source is None:
            self.state.refresh_source = self.GLib.timeout_add_seconds(30, self.periodic_refresh)
        self.refresh_all()
