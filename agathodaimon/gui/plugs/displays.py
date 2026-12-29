"""Receipt-backed display settings."""
from __future__ import annotations
from ._common import build_settings_widget
from ._display_held_link import add_held_link
PLUG={"id":"displays","title":"Displays","icon":"video-display-symbolic","order":30,"parent":None}
_SCALE_HELP = ("Makes everything on the screen bigger at once: windows, text, icons and the pointer. "
               "To make only the text bigger, use Appearance → Text size.")
SPECS=[
 {"field":"output","title":"Display","kind":"choice"},
 {"field":"resolution","title":"Resolution","kind":"choice"},
 {"field":"refresh_rate","title":"Refresh rate (Hz)","kind":"choice","number":True},
 {"field":"scale","title":"Scale","kind":"choice","number":True},
 {"field":"orientation","title":"Orientation","kind":"choice"},
 {"field":"brightness","title":"Brightness (%)","kind":"spin","minimum":0,"maximum":100,"step":1,"hide_absent":True,"absent":"External displays control brightness on the screen"},
 {"field":"hdr","title":"HDR","kind":"switch","door":"/api/v1/settings/display/hdr/set","hide_absent":True,"absent":"This display doesn't report HDR"},
 {"field":"adaptive_sync","title":"Adaptive sync","kind":"switch","door":"/api/v1/settings/display/adaptive-sync/set","hide_absent":True,"absent":"This display doesn't report adaptive sync"},
]

def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, GObject, Gtk

    held_link = {"control": None, "headless": None}

    def describe(receipt):
        if receipt.get("headless") is True:
            return ("No screen plugged in — plug in a TV or monitor to adjust display settings. "
                    "Plugged-in displays start on Automatic.")
        return ""

    def disable_headless(receipt):
        held_link["headless"] = receipt.get("headless") is True
        if held_link["control"] is not None:
            held_link["control"].set_headless(held_link["headless"])
        if receipt.get("headless") is not True:
            return
        titles = {spec["title"] for spec in SPECS}

        def disable(widget):
            if isinstance(widget, Adw.PreferencesRow) and widget.get_title() in titles:
                widget.set_sensitive(False)
            child = widget.get_first_child()
            while child is not None:
                disable(child)
                child = child.get_next_sibling()

        disable(page)

    page = build_settings_widget(PLUG, "display", "", SPECS,
                                 on_read=disable_headless, group_description=describe)

    def shorten_current_scale(combo, _param):
        model = combo.get_model()
        if model is None or model.get_n_items() == 0:
            return
        label = model.get_string(0)
        try:
            short = format(float(label), ".6g")
        except (TypeError, ValueError):
            return
        if short != label:
            model.splice(0, 1, [short])

    def connect_scale(widget):
        if isinstance(widget, Adw.PreferencesRow) and widget.get_title() == "Scale":
            if isinstance(widget, Adw.ComboRow):
                widget.set_subtitle(_SCALE_HELP)
                widget.connect("notify::model", shorten_current_scale)
            else:
                widget.set_tooltip_text(_SCALE_HELP)
        child = widget.get_first_child()
        while child is not None:
            connect_scale(child)
            child = child.get_next_sibling()

    connect_scale(page)
    held_link["control"] = add_held_link(page, Adw, Gtk, GLib, GObject, held_link["headless"])
    return page
