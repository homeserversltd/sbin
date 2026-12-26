"""Native app manager rows."""
from __future__ import annotations

from typing import Any
from ._common_requests import (
    _DOOR_LIST,
    _background,
    _direct_request,
    _receipt_ok,
    _refusal_signal,
    _settings_request,
)
from ._common_widgets import _connect_row_navigation

def add_manager_row(page: Any, title: str, button_text: str, program: str, *,
                    resting_sentence: str = "", refusal_sentences: dict[str, str] | None = None) -> Any:
    """Toggle a native app and show the outcome on the row that asked."""
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, GObject, Gtk

    group = Adw.PreferencesGroup()
    page.add(group)
    row = Adw.ActionRow(title=title, subtitle="Checking if this app can be opened…")
    button = Gtk.Button(label=button_text, valign=Gtk.Align.CENTER)
    button.set_sensitive(False)
    row.add_suffix(button)
    group.add(row)
    _connect_row_navigation(row, Gtk, Adw, GObject)

    def find_subtitle(widget: Any) -> Any:
        for child in widget:
            if isinstance(child, Gtk.Label) and child.has_css_class("subtitle"):
                return child
            found = find_subtitle(child)
            if found is not None:
                return found
        return None

    subtitle_label = find_subtitle(row)
    refusal_sentences = refusal_sentences or {}
    running = busy = False
    outcome_timer = 0

    def set_message(message: str, signal: str = "") -> None:
        subtitle = GLib.markup_escape_text(message)
        if signal:
            # Keep the sentence at the normal subtitle size; only the signal is smaller.
            subtitle += "\n<small>" + GLib.markup_escape_text(signal) + "</small>"
        row.set_subtitle(subtitle)
        if subtitle_label is not None:
            subtitle_label.set_selectable(bool(signal))

    def checked(receipt: dict[str, Any] | None, error: str | None) -> bool:
        routes = receipt.get("routes") if receipt is not None else None
        enabled = isinstance(routes, list) and "/api/v1/face/app" in routes
        if error is not None:
            message = "Couldn't check whether this app can be opened."
        else:
            message = resting_sentence if enabled else "This app can't be opened from Settings on this device."
        set_message(message)
        row.set_sensitive(enabled)
        button.set_sensitive(enabled)
        return False

    def clear_outcome() -> bool:
        nonlocal outcome_timer
        outcome_timer = 0
        set_message(resting_sentence)
        return False

    def finished(receipt: dict[str, Any] | None, _error: str | None) -> bool:
        nonlocal running, busy, outcome_timer
        busy = False
        if receipt is not None and not _receipt_ok(receipt):
            signal = _refusal_signal(receipt)
            set_message(refusal_sentences.get(signal, "Couldn't open or close this app."), signal)
        elif receipt is not None and isinstance(reported := receipt.get("running"), bool):
            running = reported
            set_message("Opened" if running else "Closed")
            outcome_timer = GLib.timeout_add(3000, clear_outcome)
        else:
            set_message("Couldn't tell whether this app opened or closed.")
        return False

    def toggle() -> dict[str, Any]:
        return _direct_request("/api/v1/face/app", "POST", {"id": program, "action": "toggle"})

    def on_click(_button: Any) -> None:
        nonlocal busy, outcome_timer
        if busy or not button.is_sensitive():
            return
        if outcome_timer:
            GLib.source_remove(outcome_timer)
            outcome_timer = 0
        busy = True
        # There is no read of the app's running state before the first press.
        set_message("Closing…" if running else "Opening…")
        _background(GLib, toggle, finished)

    button.connect("clicked", on_click)
    _background(GLib, lambda: _settings_request(_DOOR_LIST, {}), checked)
    return group
