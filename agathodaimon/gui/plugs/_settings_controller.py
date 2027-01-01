"""Shared receipt-backed settings controller."""
from __future__ import annotations

from typing import Any, Callable
from dataclasses import dataclass, field
from ._common_slider import _LiveSlider
from ._common_widgets import _connect_row_navigation, _group, _page
from ._settings_controls import SettingsControls
from ._settings_io import SettingsIO
from ._settings_presentation import SettingsPresentation


@dataclass
class SettingsViewState:
    hydrating: bool = False
    hydrated: bool = False
    read_generation: int = 0
    values: dict[str, Any] = field(default_factory=dict)
    status: dict[str, Any] = field(default_factory=dict)
    applications: list[Any] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


class SettingsWidgetController(SettingsControls, SettingsPresentation, SettingsIO):
    def build(self, plug: dict[str, Any], family: str, group_title: str, specs: list[dict[str, Any]], *, required_route: str | None = None, mutation_method: str = "PATCH", page: Any = None, on_read: Callable[[dict[str, Any]], None] | None = None, advanced_title: str = "Advanced", advanced_subtitle: str = "", group_description: Callable[[dict[str, Any]], str] | None = None):
        self.specs = specs
        self.family = family
        self.required_route = required_route
        self.mutation_method = mutation_method
        self.page = page
        self.on_read = on_read
        self.group_description = group_description
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, GLib, GObject, Gtk
        self.Adw = Adw
        self.GLib = GLib
        self.GObject = GObject
        self.Gdk = Gdk
        self.Gtk = Gtk

        if self.page is None:
            self.page = _page(self.Adw, plug)
        self.group = _group(self.Adw, self.page, group_title)
        self.groups = {group_title: self.group}
        for spec in self.specs:
            title = spec.get("group", group_title)
            if title not in self.groups:
                self.groups[title] = _group(self.Adw, self.page, title)
        self.field_groups = {spec["field"]: self.groups[spec.get("group", group_title)] for spec in self.specs}

        self.state = SettingsViewState()
        self.rows: dict[str, Any] = {}
        self.status_rows: dict[str, Any] = {}
        self.unavailable_rows: dict[str, Any] = {}
        self.absent_reasons: dict[str, str] = {}
        self.hidden_absent_fields = {spec["field"] for spec in self.specs if spec.get("hide_absent") is True}
        self.advanced_fields = {spec["field"] for spec in self.specs if spec.get("advanced")}
        self.advanced_expander = self.Adw.ExpanderRow(title=self.GLib.markup_escape_text(advanced_title),
                                           subtitle=self.GLib.markup_escape_text(advanced_subtitle),
                                           expanded=False) if self.advanced_fields else None
        self.status_generation: dict[str, int] = {}
        self.getters: dict[str, Any] = {}
        self.setters: dict[str, Any] = {}
        self.static_signals: dict[str, str] = {}
        self.readonly_signals: dict[str, str] = {}
        self.sliders: dict[str, _LiveSlider] = {}
        self.spin_locks: dict[str, Callable[[bool], None]] = {}
        self.action_buttons: dict[str, Any] = {}
        self.choices: dict[str, dict[str, Any]] = {}
        self.programs: dict[str, dict[str, Any]] = {}
        self.more = object()
        self.program_specs = {spec["field"]: spec for spec in self.specs if spec.get("kind") == "program"}
        self.reset_queue: list[str] = []
        self.reset_group = reset_row = None
        self.pending: dict[str, Any] = {}
        self.awaiting_read: set[str] = set()
        self.slider_reads: set[str] = set()
        self.lost_replies: dict[str, tuple[Any, str]] = {}
        self.late_reads: set[str] = set()
        self.returned_fields: set[str] = set()
        self.help_fields = {spec["field"] for spec in self.specs
                       if isinstance(spec.get("info"), str) and spec["info"].strip()}
        self.read_focus_field: str | None = None
        self.numeric_choices = {spec["field"] for spec in self.specs
                           if spec.get("kind") == "choice" and spec.get("number") is True}

        self.read_error = self.Adw.ActionRow(title="Couldn't read these settings", focusable=True, selectable=False)
        self.read_error.set_visible(False)
        self.group.add(self.read_error)

        self.build_rows()
        self.build_reset_control()
        return self.start_reading()

    def start_reading(self):
        _connect_row_navigation(self.read_error, self.Gtk, self.Adw, self.GObject)
        self.read_error.connect("activated", lambda _row: self.refresh())
        self._mapped_once = False
        self.page.connect("map", self._on_map)
        self.refresh()
        return self.page

    def _on_map(self, _page):
        # Build already dispatched the first read. A revisit must also retry
        # a failed read, or supersede one started before the page was parked.
        if self._mapped_once:
            self.refresh()
        self._mapped_once = True
