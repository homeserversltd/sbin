"""Read-only appliance system summary: the neofetch facts as themed rows."""
from __future__ import annotations

import os
import re

from . import _common
from ._common import _page

PLUG = {"id": "about-system", "title": "About System", "icon": "help-about-symbolic", "order": 5, "parent": None}

_GROUPS = (
    ("Appliance", (("product", "Product"), ("born", "Born"), ("hostname", "Hostname"), ("local_ip", "Local IP"))),
    ("Software", (("operating_system", "Operating System"), ("kernel", "Kernel"), ("packages", "Packages"),
                  ("wm", "Window Manager"), ("uptime", "Uptime"))),
    ("Hardware", (("model", "Model"), ("processor", "Processor"), ("graphics", "Graphics"),
                  ("memory", "Memory"), ("disk", "Disk (/)"), ("resolution", "Resolution"))),
)


def _wm() -> str:
    if os.environ.get("SWAYSOCK"):
        return "Sway"
    if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return "Hyprland"
    return os.environ.get("XDG_CURRENT_DESKTOP", "")


def _resolution(Gdk) -> str:
    display = Gdk.Display.get_default()
    if display is None:
        return ""
    monitors = list(display.get_monitors())
    physical = [monitor for monitor in monitors
                if not (monitor.get_connector() or "").upper().startswith("HEADLESS-")]
    modes = []
    for monitor in physical or monitors:
        geometry = monitor.get_geometry()
        scale = monitor.get_scale() if hasattr(monitor, "get_scale") else monitor.get_scale_factor()
        width, height = round(geometry.width * scale), round(geometry.height * scale)
        refresh = monitor.get_refresh_rate()
        modes.append(f"{width}x{height}" + (f" @ {refresh / 1000:.0f}Hz" if refresh > 0 else ""))
    return ", ".join(modes)


def _capacity(value: str, unit: str, bytes_per_unit: int) -> str:
    match = re.fullmatch(rf"(\d+(?:\.\d+)?){unit} / (\d+(?:\.\d+)?){unit}", value)
    if match is None:
        return value
    used, total = (float(number) * bytes_per_unit / 1_000_000_000 for number in match.groups())
    return f"{used:.1f} GB of {total:.1f} GB"


def _memory(value: str) -> str:
    return _capacity(value, "MiB", 2**20)


def _disk(value: str) -> str:
    return _capacity(value, "GiB", 2**30)


def _summary() -> dict:
    reply = _common._settings_request(
        "/api/v1/appliance/appliance-system-summary/read-the-software-and-hardware-facts-of-the-about-page-in-one-call", {})
    return reply if _common._receipt_ok(reply) else {}


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, GLib, Gtk, Pango

    page = _page(Adw, PLUG)
    missing = "Not available on this device"
    local = {"wm": _wm(), "resolution": "Loading…"}
    labels = {}
    extra_graphics = []
    generation = 0

    def make_row(title, value):
        row = Gtk.ListBoxRow(activatable=False, selectable=False)
        columns = Gtk.Box(spacing=12, margin_start=12, margin_end=12, margin_top=8, margin_bottom=8)
        # The title gets spare width and can wrap only between words.
        key_label = Gtk.Label(label=title, xalign=0, hexpand=True, wrap=True, wrap_mode=Pango.WrapMode.WORD)
        value_label = Gtk.Label(label=value, xalign=1, justify=Gtk.Justification.RIGHT,
                                wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=30)
        columns.append(key_label)
        columns.append(value_label)
        row.set_child(columns)
        return row, key_label, value_label

    for title, facts in _GROUPS:
        group = Adw.PreferencesGroup()
        page.add(group)
        line = Gtk.Box(spacing=24)
        heading = Gtk.Label(label=title, xalign=0, valign=Gtk.Align.START, width_chars=10, margin_top=16)
        heading.add_css_class("heading")
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, hexpand=True)
        rows.add_css_class("boxed-list")
        for field, name in facts:
            value = (local[field].strip() or missing) if field in local else "Loading…"
            row, key_label, value_label = make_row(name, value)
            if field in ("hostname", "local_ip"):
                value_label.set_selectable(True)
            rows.append(row)
            labels[field] = (row, key_label, value_label)
        line.append(heading)
        line.append(rows)
        group.add(line)

    def finish(read_generation, reply, _error):
        if read_generation != generation:
            return GLib.SOURCE_REMOVE
        reply = reply or {}
        for field, (_, _, label) in labels.items():
            if field in local or field == "graphics":
                continue
            value = reply.get(field)
            value = value.strip() if isinstance(value, str) else ""
            if field == "packages":
                value = value.removesuffix(" (dpkg)")
            elif field == "memory":
                value = _memory(value)
            elif field == "disk":
                value = _disk(value)
            fallback = "Not recorded on this device" if field == "born" else missing
            label.set_text(value or fallback)

        row, key_label, value_label = labels["graphics"]
        rows = row.get_parent()
        for extra in extra_graphics:
            rows.remove(extra)
        extra_graphics.clear()
        raw = reply.get("graphics")
        graphics = []
        if isinstance(raw, (list, tuple)):
            graphics = [(str(item[0]), str(item[1])) for item in raw
                        if isinstance(item, (list, tuple)) and len(item) == 2]
        if graphics:
            name, device = graphics[0]
            key_label.set_text(name)
            value_label.set_text(device.strip() or missing)
            for index, (name, device) in enumerate(graphics[1:], row.get_index() + 1):
                extra, _, _ = make_row(name, device.strip() or missing)
                rows.insert(extra, index)
                extra_graphics.append(extra)
        else:
            key_label.set_text("Graphics")
            value_label.set_text(missing)
        return GLib.SOURCE_REMOVE

    def on_map(_page):
        nonlocal generation
        generation += 1
        read_generation = generation
        # Gdk's monitor model belongs to the GTK thread; the door read does not.
        labels["resolution"][2].set_text(_resolution(Gdk).strip() or missing)
        _common._background(GLib, _summary, lambda reply, error: finish(read_generation, reply, error))

    page.connect("map", on_map)
    return page
