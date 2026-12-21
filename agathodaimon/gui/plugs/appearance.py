"""Receipt-backed appearance settings."""
from __future__ import annotations

from ._common import (
    _background,
    _read_settings,
    _receipt_ok,
    _refusal_signal,
    _settings_request,
    _signal,
    build_settings_widget,
)

PLUG = {
    "id": "appearance",
    "title": "Appearance",
    "icon": "preferences-desktop-appearance-symbolic",
    "order": 40,
    "parent": None,
}

SPECS = [
    {
        "field": "color_scheme",
        "title": "Color scheme",
        "kind": "combo",
        "options": ["light", "dark"],
        "info": "Switches apps between light and dark. Most apps follow it at once; a few older apps may not.",
    },
    {
        "field": "theme",
        "title": "Theme",
        "kind": "choice",
        "info": "Changes the colors used across the desktop and its apps.",
    },
    {
        "field": "wallpaper",
        "title": "Wallpaper",
        "kind": "choice",
        "info": "The picture behind your windows. Choose an installed image or add one to the folder below.",
    },
    {
        "field": "icon_theme",
        "title": "Icon theme",
        "kind": "choice",
        "info": "Changes the set of icons apps and menus use. It doesn't change the look of windows or buttons.",
    },
    {
        "field": "cursor_theme",
        "title": "Cursor theme",
        "kind": "choice",
        "info": "Changes how the mouse pointer looks. Nothing else.",
    },
    {
        "field": "cursor_size",
        "title": "Cursor size",
        "kind": "slider",
        "minimum": 24,
        "maximum": 96,
        "marks": [24, 30, 36, 48, 72, 96],
        "snap": True,
        "info": "How big the mouse pointer is, everywhere on the screen.",
    },
    {
        "field": "text_scale",
        "title": "Text size",
        "kind": "spin",
        "minimum": 0.5,
        "maximum": 3,
        "step": 0.05,
        "digits": 2,
        "underline_title": True,
        "info": "Makes text bigger or smaller, including in apps that choose their own font. Buttons, icons and spacing stay the same size. This is the one most people want.",
    },
    {
        "field": "font",
        "title": "Interface font",
        "kind": "choice",
        "info": "The typeface used for menus, labels and buttons. Apps that pick their own font keep theirs.",
    },
    {
        "field": "font_size",
        "title": "Interface font size",
        "kind": "spin",
        "minimum": 6,
        "maximum": 72,
        "info": "The size of that interface font only. Apps that set their own text size may not follow it; to make text bigger, use Text size.",
    },
]


def _add_info(row, text: str, Gtk, Adw) -> None:
    label = Gtk.Label(label=text, wrap=True, max_width_chars=40)
    popover = Gtk.Popover()
    popover.set_child(label)
    button = Gtk.MenuButton(icon_name="help-about-symbolic", valign=Gtk.Align.CENTER)
    button.add_css_class("flat")
    button.set_focusable(True)
    button.set_tooltip_text(text)
    button.set_popover(popover)
    row.add_prefix(button)


def _drop_in_hint(paths: object) -> str:
    supplied = paths if isinstance(paths, dict) else {}
    themes = supplied.get("themes") or "~/.local/share/homeserver/themes"
    wallpapers = supplied.get("wallpapers") or "~/Pictures/Wallpapers"
    return (
        f"Theme packs (.json): {themes}\n"
        f"Wallpaper images (.png, .jpg, .jpeg, .webp): {wallpapers}"
    )


def build_widget():
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    from ._attendance import ATTENDANCE_REFUSALS, GATE

    page = Adw.PreferencesPage(title=PLUG["title"], icon_name=PLUG["icon"])
    color_group = Adw.PreferencesGroup()
    color_row = Adw.EntryRow(title="Custom theme color")
    color_row.set_show_apply_button(True)
    reset_button = Gtk.Button(label="Reset")
    reset_button.set_valign(Gtk.Align.CENTER)
    reset_button.set_tooltip_text("Use the selected theme's default color")
    reset_button.update_property(
        [Gtk.AccessibleProperty.LABEL], ["Use the selected theme's default color"]
    )
    color_row.add_suffix(reset_button)
    _add_info(
        color_row,
        "Enter a custom highlight color as #RRGGBB. Leave it blank or reset to use the selected theme's default.",
        Gtk,
        Adw,
    )
    color_row.set_sensitive(False)
    color_group.add(color_row)

    current_row = Adw.ActionRow(title="Current color", subtitle="Reading settings…")
    current_row.set_activatable(False)
    color_group.add(current_row)

    status_row = Adw.ActionRow(focusable=True, activatable=False, selectable=False)
    status_row.set_visible(False)
    color_group.add(status_row)

    hint_row = Adw.ActionRow(
        title="Drop-in folders",
        subtitle=_drop_in_hint(None),
        focusable=False,
        activatable=False,
        selectable=False,
    )
    color_group.add(hint_row)

    state = {"supported": False, "busy": False, "current": None, "status_timer": 0}

    def set_status(message: str = "", signal: str = "") -> None:
        visible = bool(message)
        status_row.set_title(message)
        status_row.set_subtitle(GLib.markup_escape_text(signal))
        status_row.set_visible(visible)
        if signal:
            for child in _labels(status_row, Gtk):
                if child.has_css_class("subtitle"):
                    child.set_selectable(True)
                    child.add_css_class("dim-label")

    def _clear_status() -> bool:
        state["status_timer"] = 0
        set_status()
        return False

    def show_current(value: object) -> None:
        state["current"] = value
        if isinstance(value, str) and value:
            color_row.set_text(value)
            current_row.set_subtitle(value)
        else:
            color_row.set_text("")
            current_row.set_subtitle("Using the selected theme's default")

    def on_read(receipt: dict) -> None:
        values = receipt.get("values")
        supported = isinstance(values, dict) and "theme_color" in values
        state["supported"] = supported
        if supported:
            value = values.get("theme_color")
            if value is None or isinstance(value, str):
                if not state["busy"]:
                    show_current(value)
                color_row.set_sensitive(True)
                reset_button.set_sensitive(True)
                if not state["busy"]:
                    set_status()
            else:
                color_row.set_sensitive(False)
                reset_button.set_sensitive(False)
                current_row.set_subtitle("The current color could not be read")
                set_status("Couldn't read the current color.")
        else:
            color_row.set_sensitive(False)
            reset_button.set_sensitive(False)
            current_row.set_subtitle("Custom theme colors aren't available yet")
            set_status("Can't be changed from Settings yet")

        hint_row.set_subtitle(_drop_in_hint(receipt.get("drop_in_paths")))

    def finish_color(result, error: str | None) -> bool:
        state["busy"] = False
        color_row.set_sensitive(state["supported"])
        reset_button.set_sensitive(state["supported"])
        if error:
            set_status("Couldn't confirm this change.", error)
            return False

        receipt, readback = result if result is not None else (None, None)
        if receipt is None or not _receipt_ok(receipt):
            if isinstance(receipt, dict):
                signal = _refusal_signal(receipt) or _signal(receipt) or "Setting refused"
            else:
                signal = "Setting refused"
            sentence = (
                "Enter a color in #RRGGBB format."
                if signal.startswith("invalid:theme_color") else "Not saved"
            )
            set_status(sentence, signal)
            return False

        if not isinstance(readback, dict) or not _receipt_ok(readback):
            signal = _refusal_signal(readback) if isinstance(readback, dict) else ""
            set_status("Couldn't confirm this change.", signal or "appearance-read-refused")
            return False
        values = readback.get("values")
        if not isinstance(values, dict) or "theme_color" not in values:
            set_status("Couldn't confirm this change.", "theme_color-readback-missing")
            return False
        value = values.get("theme_color")
        if value is not None and not isinstance(value, str):
            set_status("Couldn't read the current color.", "invalid:theme_color")
            return False
        show_current(value)
        set_status("Saved")
        if state["status_timer"]:
            GLib.source_remove(state["status_timer"])
        state["status_timer"] = GLib.timeout_add_seconds(3, _clear_status)
        return False

    def save_color(value: str | None) -> None:
        if state["busy"] or not state["supported"]:
            return
        if state["status_timer"]:
            GLib.source_remove(state["status_timer"])
            state["status_timer"] = 0
        state["busy"] = True
        color_row.set_sensitive(False)
        reset_button.set_sensitive(False)
        set_status("Saving…")

        def work():
            stale_attendance = GATE.attendance
            receipt = _settings_request(
                "/api/v1/settings/appearance/set", {"theme_color": value}
            )
            signal = _refusal_signal(receipt)
            if (not _receipt_ok(receipt) and signal in ATTENDANCE_REFUSALS
                    and GATE.reopen_inline(page, stale_attendance=stale_attendance)):
                receipt = _settings_request(
                    "/api/v1/settings/appearance/set", {"theme_color": value}
                )
            if not _receipt_ok(receipt):
                return receipt, None
            return receipt, _read_settings("appearance")

        _background(GLib, work, finish_color)

    color_row.connect("apply", lambda _row: save_color(color_row.get_text()))
    reset_button.connect("clicked", lambda _button: save_color(None))

    build_settings_widget(
        PLUG,
        "appearance",
        "",
        SPECS,
        page=page,
        on_read=on_read,
    )
    page.add(color_group)
    return page


def _labels(widget, Gtk):
    child = widget.get_first_child()
    while child is not None:
        if isinstance(child, Gtk.Label):
            yield child
        yield from _labels(child, Gtk)
        child = child.get_next_sibling()
