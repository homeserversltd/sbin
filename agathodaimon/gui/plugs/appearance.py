"""Receipt-backed appearance settings."""
from __future__ import annotations

import threading
from pathlib import Path

from . import manual
from ._settings_controller import SettingsWidgetController

PLUG = {
    "id": "appearance",
    "title": "Appearance",
    "icon": "preferences-desktop-appearance-symbolic",
    "order": 40,
    "parent": None,
}

DESKTOP_SPECS = [
    {
        "field": "color_scheme",
        "title": "Color scheme",
        "kind": "combo",
        "options": [{"value": "light", "label": "Light"}, {"value": "dark", "label": "Dark"}],
    },
    {
        "field": "theme",
        "title": "Theme",
        "kind": "choice",
    },
    {
        "field": "wallpaper",
        "title": "Wallpaper",
        "kind": "choice",
        "absent": "Default",
        "allow_none": True,
    },
]

PERSONALIZATION_SPECS = [
    {
        "field": "icon_theme",
        "title": "Icon theme",
        "kind": "choice",
    },
    {
        "field": "cursor_theme",
        "title": "Cursor theme",
        "kind": "choice",
    },
    {
        "field": "cursor_size",
        "title": "Cursor size",
        "kind": "slider",
        "minimum": 24,
        "maximum": 96,
        "marks": [24, 30, 36, 48, 72, 96],
        "snap": True,
    },
    {
        "field": "text_scale",
        "title": "Text size",
        "kind": "spin",
        "minimum": 0.5,
        "maximum": 3,
        "step": 0.05,
        "digits": 2,
        "subtitle": "Scales text across apps",
    },
    {
        "field": "font",
        "title": "Interface font",
        "kind": "choice",
    },
    {
        "field": "font_size",
        "title": "Interface font size",
        "kind": "spin",
        "minimum": 6,
        "maximum": 72,
        "subtitle": "Menus, labels, and buttons only",
    },
]


def build_widget():
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk

    page = Adw.PreferencesPage(title=PLUG["title"], icon_name=PLUG["icon"])
    group = Adw.PreferencesGroup()
    folder_paths = {}

    def add_folder_row(key, title, label, description, default_path):
        row = Adw.ActionRow(title=title, subtitle=description)
        button = Gtk.Button(label=label, valign=Gtk.Align.CENTER)

        def launched(_source, result):
            try:
                Gio.AppInfo.launch_default_for_uri_finish(result)
            except GLib.Error:
                row.set_subtitle("Could not open this folder in your file manager.")

        def open_folder(button):
            folder = Path(folder_paths.get(key) or default_path)
            try:
                folder = folder.expanduser()
                uri = folder.as_uri()
                folder.mkdir(parents=True, exist_ok=True)
            except (OSError, RuntimeError, ValueError):
                row.set_subtitle("Could not create or access this folder.")
                return
            row.set_subtitle(description)
            try:
                Gio.AppInfo.launch_default_for_uri_async(
                    uri, button.get_display().get_app_launch_context(), None, launched
                )
            except GLib.Error:
                row.set_subtitle("Could not open this folder in your file manager.")

        button.connect("clicked", open_folder)
        row.add_suffix(button)
        row.set_activatable_widget(button)
        group.add(row)

    add_folder_row("themes", "Custom themes", "Open themes folder",
                   "Add theme packs (.json) here.", "~/.local/share/homeserver/themes")
    add_folder_row("wallpapers", "Wallpapers", "Open wallpapers folder",
                   "Add wallpaper images here.", "~/Pictures/Wallpapers")

    guide_description = "Learn how to create drop-in themes and add wallpapers."
    guide_row = Adw.ActionRow(title="Custom themes guide", subtitle=guide_description)
    guide_button = Gtk.Button(label="Open guide", valign=Gtk.Align.CENTER)
    guide_row.add_suffix(guide_button)
    group.add(guide_row)
    in_flight = False

    def launched(_source, result) -> None:
        try:
            Gio.AppInfo.launch_default_for_uri_finish(result)
        except GLib.Error:
            guide_row.set_subtitle("Could not open the guide in your browser.")
        else:
            guide_row.set_subtitle(guide_description)

    def deliver(url: str | None) -> bool:
        nonlocal in_flight
        in_flight = False
        guide_button.set_sensitive(True)
        if url is None:
            guide_row.set_subtitle("The guide is unavailable right now.")
        else:
            guide_row.set_subtitle(guide_description)
            try:
                Gio.AppInfo.launch_default_for_uri_async(
                    url, guide_button.get_display().get_app_launch_context(), None, launched
                )
            except GLib.Error:
                guide_row.set_subtitle("Could not open the guide in your browser.")
        return False

    def lookup() -> None:
        try:
            url, _reason = manual.resolve_manual_url("how/custom-themes.md")
        except Exception:
            url = None
        GLib.idle_add(deliver, url)

    def clicked(_button) -> None:
        nonlocal in_flight
        if in_flight:
            return
        in_flight = True
        guide_button.set_sensitive(False)
        guide_row.set_subtitle("Finding the guide…")
        try:
            threading.Thread(target=lookup, daemon=True).start()
        except RuntimeError:
            in_flight = False
            guide_button.set_sensitive(True)
            guide_row.set_subtitle("The guide is unavailable right now.")

    guide_button.connect("clicked", clicked)

    def on_read(receipt: dict) -> None:
        paths = receipt.get("drop_in_paths")
        folder_paths.clear()
        if isinstance(paths, dict):
            folder_paths.update((key, path) for key, path in paths.items() if isinstance(path, str))

    controller = SettingsWidgetController()
    controller.build(
        PLUG,
        "appearance",
        "Desktop",
        DESKTOP_SPECS + [dict(spec, group="Icons, Pointer and Text") for spec in PERSONALIZATION_SPECS],
        page=page,
        on_read=on_read,
    )
    for spec in PERSONALIZATION_SPECS:
        if "subtitle" in spec:
            controller.rows[spec["field"]].set_subtitle(spec["subtitle"])
    page.add(group)
    return page
