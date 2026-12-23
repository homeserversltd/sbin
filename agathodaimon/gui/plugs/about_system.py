"""Read-only appliance system summary: the neofetch facts as themed rows."""
from __future__ import annotations

import os
import re

from . import _common
from ._common import _page

PLUG = {"id": "about-system", "title": "About System", "icon": "help-about-symbolic", "order": 0, "parent": None}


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
    modes = []
    for monitor in display.get_monitors():
        geometry = monitor.get_geometry()
        scale = monitor.get_scale() if hasattr(monitor, "get_scale") else monitor.get_scale_factor()
        width, height = round(geometry.width * scale), round(geometry.height * scale)
        refresh = monitor.get_refresh_rate()
        modes.append(f"{width}x{height}" + (f" @ {refresh / 1000:.0f}Hz" if refresh > 0 else ""))
    return ", ".join(modes)


def _memory(value: str) -> str:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)MiB / (\d+(?:\.\d+)?)MiB", value)
    if match is None:
        return value
    used, total = (float(number) * 1_048_576 / 1_000_000_000 for number in match.groups())
    return f"{used:.1f} GB of {total:.1f} GB"


def _groups(Gdk) -> list[tuple[str, list[tuple[str, str]]]]:
    try:
        reply = _common._settings_request(
            "/api/v1/appliance/appliance-system-summary/read-the-software-and-hardware-facts-of-the-about-page-in-one-call", {})
        if not _common._receipt_ok(reply):
            reply = {}
    except RuntimeError:
        reply = {}
    graphics = [(str(title), str(device)) for title, device in (reply.get("graphics") or ())] or [("Graphics", "")]
    return [
        ("Appliance", [
            ("Product", reply.get("product", "")),
            ("Born", reply.get("born", "")),
            ("Hostname", reply.get("hostname", "")),
            ("Local IP", reply.get("local_ip", "")),
        ]),
        ("Software", [
            ("Operating System", reply.get("operating_system", "")),
            ("Kernel", reply.get("kernel", "")),
            ("Packages", reply.get("packages", "").removesuffix(" (dpkg)")),
            ("Window Manager", _wm()),
            ("Uptime", reply.get("uptime", "")),
        ]),
        ("Hardware", [
            ("Model", reply.get("model", "")),
            ("Processor", reply.get("processor", "")),
            *graphics,
            ("Memory", _memory(reply.get("memory", ""))),
            ("Disk (/)", reply.get("disk", "")),
            ("Resolution", _resolution(Gdk)),
        ]),
    ]


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, Gtk, Pango

    page = _page(Adw, PLUG)
    for title, facts in _groups(Gdk):
        group = Adw.PreferencesGroup()
        page.add(group)
        line = Gtk.Box(spacing=24)
        heading = Gtk.Label(label=title, xalign=0, valign=Gtk.Align.START, width_chars=10, margin_top=16)
        heading.add_css_class("heading")
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, hexpand=True)
        rows.add_css_class("boxed-list")
        for key, value in facts:
            row = Gtk.ListBoxRow(activatable=False, selectable=False)
            columns = Gtk.Box(spacing=12, margin_start=12, margin_end=12, margin_top=8, margin_bottom=8)
            # The title gets spare width and can wrap only between words.
            columns.append(Gtk.Label(label=key, xalign=0, hexpand=True, wrap=True, wrap_mode=Pango.WrapMode.WORD))
            missing = "Not recorded on this device" if key == "Born" else "Not available on this device"
            value_label = Gtk.Label(
                label=value if value.strip() else missing,
                xalign=1, justify=Gtk.Justification.RIGHT,
                wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=30,
            )
            value_label.add_css_class("dim-label")
            columns.append(value_label)
            row.set_child(columns)
            rows.append(row)
        line.append(heading)
        line.append(rows)
        group.add(line)
    return page
