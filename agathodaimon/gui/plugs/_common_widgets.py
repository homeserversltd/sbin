"""Basic preference widgets and keyboard navigation."""
from __future__ import annotations

from typing import Any, Callable

_ICON_FALLBACKS = {
    "preferences-system-notifications-symbolic": ("notifications-symbolic", "mail-unread-symbolic"),
    "software-update-available-symbolic": ("system-software-update-symbolic", "folder-download-symbolic"),
    "preferences-desktop-appearance-symbolic": ("applications-graphics-symbolic", "color-select-symbolic"),
    "preferences-desktop-keyboard-shortcuts-symbolic": ("preferences-desktop-keyboard-symbolic", "input-keyboard-symbolic"),
    "preferences-desktop-apps-symbolic": ("view-app-grid-symbolic", "applications-system-symbolic"),
    "battery-symbolic": ("battery-full-symbolic",),
    "preferences-desktop-font-symbolic": ("font-select-symbolic",),
    "preferences-system-time-symbolic": ("clock-symbolic", "appointment-soon-symbolic"),
    "system-software-install-symbolic": ("package-x-generic-symbolic", "system-software-update-symbolic"),
    "video-display-symbolic": ("preferences-desktop-display-symbolic", "computer-symbolic"),
    "web-browser-symbolic": ("internet-web-browser-symbolic", "applications-internet-symbolic"),
}


def install_top_toast_overlay(Gtk: Any, GLib: Any, child: Any) -> Any:
    """Float save feedback on a page without measuring or picking it."""
    overlay = Gtk.Overlay(child=child)
    pill = Gtk.Label(css_classes=["osd", "settings-save-toast"],
                     can_focus=False, focusable=False, can_target=False)
    revealer = Gtk.Revealer(child=pill, transition_type=Gtk.RevealerTransitionType.CROSSFADE,
                            halign=Gtk.Align.CENTER, valign=Gtk.Align.START, margin_top=10,
                            can_focus=False, focusable=False, can_target=False)
    overlay.add_overlay(revealer)
    overlay.set_measure_overlay(revealer, False)
    source = 0
    generation = 0

    def clear(_widget):
        nonlocal source, generation
        generation += 1
        if source:
            GLib.source_remove(source)
            source = 0
        revealer.set_reveal_child(False)

    def show(message, timeout_ms=2400):
        nonlocal source, generation
        if source:
            GLib.source_remove(source)
        generation += 1
        current = generation
        pill.set_label(message)
        revealer.set_reveal_child(True)

        def dismiss():
            nonlocal source
            if generation == current:
                source = 0
                revealer.set_reveal_child(False)
            return GLib.SOURCE_REMOVE

        source = GLib.timeout_add(timeout_ms, dismiss)

    overlay._show_top_toast = show
    overlay.connect("unmap", clear)
    overlay.connect("unrealize", clear)
    overlay.connect("destroy", clear)
    return overlay


def show_saved_toast(widget: Any, message: str = "Saved") -> None:
    """Prefer the shell's save overlay over any nested Adwaita overlay."""
    ancestor = widget
    while ancestor is not None:
        show = getattr(ancestor, "_show_top_toast", None)
        if show is not None:
            show(message)
            return
        ancestor = ancestor.get_parent()
    if widget is None or widget.get_parent() is None:
        return
    try:
        from gi.repository import Adw
    except ImportError:
        return
    fallback = widget.get_ancestor(Adw.ToastOverlay)
    if fallback is not None:
        fallback.add_toast(Adw.Toast(title=message, timeout=2))


def resolve_icon_name(display: Any, icon_name: str) -> str:
    """Prefer the requested symbolic icon, then the theme's closest alternatives."""
    from gi.repository import Gtk

    theme = Gtk.IconTheme.get_for_display(display)
    for name in (icon_name, *_ICON_FALLBACKS.get(icon_name, ())):
        if theme.has_icon(name):
            return name
    return icon_name


def _row(Adw: Any, title: str, subtitle: str = "") -> Any:
    row = Adw.ActionRow(use_markup=False)
    row.set_title(title)
    row.set_subtitle(subtitle)
    return row


def _missing(Adw: Any, group: Any) -> None:
    group.add(_row(Adw, "not configured"))


def _page(Adw: Any, plug: dict[str, Any]) -> Any:
    return Adw.PreferencesPage(title=plug["title"], icon_name=plug["icon"])


def _group(Adw: Any, page: Any, title: str) -> Any:
    from gi.repository import GLib

    group = Adw.PreferencesGroup(title=GLib.markup_escape_text(title, -1))
    page.add(group)
    return group


def _disabled(Gtk: Any, Adw: Any, group: Any, title: str) -> None:
    """Retain the read-only plug fallback for panes without an admitted door."""
    row = _row(Adw, title, "Settings are not available yet")
    control = Gtk.Entry()
    control.set_editable(False)
    control.set_sensitive(False)
    control.set_placeholder_text("Unavailable")
    row.add_suffix(control)
    row.set_sensitive(False)
    group.add(row)


def _inside(widget: Any, ancestor: Any) -> bool:
    return widget is not None and (widget == ancestor or widget.is_ancestor(ancestor))


def _focus(widget: Any) -> Any:
    root = widget.get_root()
    return root.get_focus() if root is not None else None


def _move_setting_row(box: Any, step: Any, count: int, extend: bool, modify: bool,
                      Gtk: Any, Adw: Any, GObject: Any) -> None:
    if step != Gtk.MovementStep.DISPLAY_LINES or count not in (-1, 1) or extend or modify:
        return
    row = _focus(box)
    while row is not None and row.get_parent() != box:
        if isinstance(row, Gtk.Popover):
            return
        row = row.get_parent()
    if not isinstance(row, Gtk.ListBoxRow):
        return

    def advance(widget: Any) -> Any:
        return widget.get_next_sibling() if count > 0 else widget.get_prev_sibling()

    def focus_usable(candidate: Any) -> bool:
        while candidate is not None:
            if (isinstance(candidate, Gtk.ListBoxRow) and candidate.get_mapped()
                    and candidate.get_focusable() and candidate.is_sensitive()
                    and not getattr(candidate, "_settings_status_line", False)
                    and candidate.grab_focus()):
                return True
            candidate = advance(candidate)
        return False

    # The list cursor can trail focus in a help button or status line.
    GObject.signal_stop_emission_by_name(box, "move-cursor")
    if focus_usable(advance(row)):
        return

    # Follow the PreferencesPage's group order, not the current row's Tab
    # order (which could reenter its help button or land on an inert row).
    group = box.get_ancestor(Adw.PreferencesGroup)
    while group is not None and (group := advance(group)) is not None:
        if isinstance(group, Adw.PreferencesGroup) and group.get_mapped():
            sibling_box = next(_children_of_type(group, Gtk.ListBox), None)
            if sibling_box is not None:
                edge = sibling_box.get_first_child() if count > 0 else sibling_box.get_last_child()
                if focus_usable(edge):
                    return
    box.error_bell()


def _connect_row_navigation(row: Any, Gtk: Any, Adw: Any, GObject: Any) -> None:
    listbox = row.get_parent()
    if isinstance(listbox, Gtk.ListBox):
        listbox.connect("move-cursor", _move_setting_row, Gtk, Adw, GObject)


def _children_of_type(widget: Any, kind: Any) -> Any:
    child = widget.get_first_child()
    while child is not None:
        if isinstance(child, kind):
            yield child
        yield from _children_of_type(child, kind)
        child = child.get_next_sibling()


def _spin_keyboard(Gtk: Any, Gdk: Any, row: Any) -> Callable[[bool], None]:
    """Keep the spin row's native focus stop; Enter grants editing at that stop."""
    spin = row.get_delegate()
    text = spin.get_delegate()
    editing = locked = False
    row.set_editable(False)

    def set_editing(active: bool) -> None:
        nonlocal editing
        editing = active
        row.set_editable(editing and not locked)
        if editing:
            # Use Adwaita's stock accent even after a step clears selection.
            text.add_css_class("accent")
        else:
            text.remove_css_class("accent")
            row.select_region(0, 0)

    def lock_editing(busy: bool) -> None:
        nonlocal locked
        locked = busy
        row.set_editable(editing and not locked)

    def leave(_controller: Any) -> None:
        if row.get_editable():
            spin.update()  # Settle typed text the same way as a native focus-out.
        set_editing(False)

    def press(keys: Any, key: int, _code: int, mods: Any) -> bool:
        if not editing and key in (Gdk.KEY_Up, Gdk.KEY_Down, Gdk.KEY_KP_Up, Gdk.KEY_KP_Down):
            # Run the ListBox binding (move-cursor), not the spin binding.
            box = row.get_parent()
            return isinstance(box, Gtk.ListBox) and keys.forward(box)
        if mods & (Gdk.ModifierType.SHIFT_MASK | Gdk.ModifierType.CONTROL_MASK |
                   Gdk.ModifierType.ALT_MASK | Gdk.ModifierType.SUPER_MASK |
                   Gdk.ModifierType.META_MASK | Gdk.ModifierType.HYPER_MASK):
            return False
        if key in (Gdk.KEY_Return, Gdk.KEY_KP_Enter, Gdk.KEY_ISO_Enter):
            if editing:
                leave(keys)
            elif not locked:
                set_editing(True)
                row.select_region(0, -1)
        elif key == Gdk.KEY_Escape and editing:
            spin.set_value(spin.get_value())  # Redraw the settled value, not the draft.
            set_editing(False)
        else:
            return False
        return True

    keys = Gtk.EventControllerKey.new()
    keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    keys.connect("key-pressed", press)
    spin.add_controller(keys)

    focus = Gtk.EventControllerFocus.new()
    focus.connect("leave", leave)
    spin.add_controller(focus)
    # A direct click on the number or its +/- controls still works natively.
    click = Gtk.GestureClick.new()
    click.set_button(0)
    click.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    click.connect("pressed", lambda *_args: set_editing(True) if not locked else None)
    spin.add_controller(click)
    return lock_editing


def _wrap_combo_labels(Gtk: Any, row: Any) -> None:
    from gi.repository import Pango

    row.set_use_subtitle(True)
    row.set_subtitle_lines(0)
    factory = Gtk.SignalListItemFactory()

    def setup(_factory: Any, item: Any) -> None:
        item.set_child(Gtk.Label(xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR,
                                 max_width_chars=40))

    def bind(_factory: Any, item: Any) -> None:
        item.get_child().set_text(item.get_item().get_string())

    factory.connect("setup", setup)
    factory.connect("bind", bind)
    row.set_list_factory(factory)


def _combo_search(Gtk: Any, Gdk: Any, row: Any) -> None:
    if not hasattr(row, "set_enable_search"):
        return
    row.set_expression(Gtk.PropertyExpression.new(Gtk.StringObject.__gtype__, None, "string"))
    if hasattr(row, "set_search_match_mode"):
        row.set_search_match_mode(Gtk.StringFilterMatchMode.SUBSTRING)
    # Use the stock list, its selection and its activation path. GTK's string
    # filter ignores case (and defaults to substring before Adwaita 1.6).
    # The info button also owns a popover, but it has neither of these.
    for popover in _children_of_type(row, Gtk.Popover):
        search = next(_children_of_type(popover, Gtk.SearchEntry), None)
        results = next(_children_of_type(popover, Gtk.ListView), None)
        if search is not None and results is not None:
            break
    else:
        return

    def enter(entry: Any) -> None:
        entry.emit("search-changed")  # Apply even the last, still debounced key.
        selection = results.get_model()
        if selection is not None and selection.get_selected_item() is not None:
            results.emit("activate", selection.get_selected())

    def escape(_keys: Any, key: int, _code: int, _mods: Any) -> bool:
        if key != Gdk.KEY_Escape or not row.get_enable_search():
            return False
        if search.get_text():
            search.set_text("")
            search.emit("search-changed")
            search.grab_focus()
        else:
            popover.popdown()
        return True

    keys = Gtk.EventControllerKey.new()
    keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    keys.connect("key-pressed", escape)
    popover.add_controller(keys)
    popover.connect("map", lambda _popover: search.grab_focus() if row.get_enable_search() else None)
    search.connect("activate", enter)
