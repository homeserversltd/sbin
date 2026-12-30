"""Open local Noesis from the settings sidebar header."""
from __future__ import annotations

from typing import Any, Callable

PLUG = None
NOESIS_URL = "http://127.0.0.1/"
ICON = "web-browser-symbolic"
TOOLTIP = "Open Noesis"


def build_indicator(show_failure: Callable[[Any, str], None]) -> Any:
    from gi.repository import Adw, Gio, GLib, Gtk

    button = Gtk.Button(child=Adw.ButtonContent(icon_name=ICON, label="Noesis"), tooltip_text=TOOLTIP)
    button.update_property([Gtk.AccessibleProperty.LABEL], [TOOLTIP])
    in_flight = False

    def launched(_source: Any, result: Any) -> None:
        nonlocal in_flight
        try:
            Gio.AppInfo.launch_default_for_uri_finish(result)
        except GLib.Error:
            show_failure(button, "Could not open Noesis in your browser.")
        else:
            button.set_tooltip_text(TOOLTIP)
        finally:
            in_flight = False

    def clicked(_button: Any) -> None:
        nonlocal in_flight
        if in_flight:
            return
        in_flight = True
        Gio.AppInfo.launch_default_for_uri_async(
            NOESIS_URL,
            button.get_display().get_app_launch_context(),
            None,
            launched,
        )

    button.connect("clicked", clicked)
    return button
