"""Keyboard shortcuts with a read-only fallback."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from agathodaimon.lib.sway_bindings import (
    human_keys, hypr_lua_bindings, key_parts, last_key, sway_bindings,
)

from ._common import _DOOR_LIST, _background, _page, _group, _settings_request, _receipt_ok
from ._common_widgets import show_saved_toast
from agathodaimon._nidus.receipt_fields import nullable_signal

PLUG = {"id": "shortcuts", "title": "Shortcuts", "icon": "preferences-desktop-keyboard-shortcuts-symbolic", "order": 70, "parent": None}

def fold_bindings(bindings):
    """Group named actions in door order without altering their wire values."""
    groups = []
    named = {}
    for binding in bindings:
        name = binding.get("name")
        name = name if isinstance(name, str) and name.strip() else ""
        if name and name in named:
            named[name].append(binding)
        else:
            group = [binding]
            groups.append(group)
            if name:
                named[name] = group
    return groups


def _binding_keys(binding):
    keys = binding.get("keys")
    if not isinstance(keys, str):
        keys = binding.get("default_keys")
    return keys if isinstance(keys, str) else ""


_GROUP_TITLES = ("Windows", "Workspaces", "Media and volume", "Apps and launchers", "Screenshots", "Other")
_ACTION_KINDS = {
    "Screenshots": r"\bscreenshot\b|\bscreen capture\b",
    "Workspaces": r"\bworkspaces?\b",
    "Media and volume": r"\b(?:volume|mute|unmute|track|play|pause|media)\b",
    "Windows": r"\bwindows?\b|\bfull ?screen\b",
    "Apps and launchers": r"^(?:open|launch|start)\b|\b(?:launcher|terminal)\b",
}


def _binding_kind(members):
    name = members[0].get("name")
    for kind, pattern in _ACTION_KINDS.items():
        if isinstance(name, str) and re.search(pattern, name, re.I):
            return kind
    for item in members:
        default = item.get("default_keys")
        key = last_key(default if isinstance(default, str) else _binding_keys(item))
        if key.lower().startswith("xf86audio"):
            return "Media and volume"
    return "Other"


def _command_caption(bindings):
    named = any(isinstance(item.get("name"), str) and item["name"].strip() for item in bindings)
    commands = [] if named else list(dict.fromkeys(item.get("command") for item in bindings
                                                   if isinstance(item.get("command"), str) and item.get("command")))
    overridden = [human_keys(_binding_keys(item)) or "(unbound)" for item in bindings
                  if item.get("overridden") is True]
    details = commands + (["Overridden: " + ", ".join(overridden)] if overridden else [])
    return " · ".join(details)


def _local_bindings(message):
    config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
    sway_socket = os.environ.get("SWAYSOCK")
    sway = "sway" in desktop or bool(sway_socket and Path(sway_socket).is_socket())
    lua = config / "hypr" / "hyprland.lua"
    if not sway and ("hyprland" in desktop or os.environ.get("HYPRLAND_INSTANCE_SIGNATURE")
                     or lua.is_file()):
        bindings = hypr_lua_bindings(lua)
        return bindings, ("Shortcuts are read-only here and can be changed on Sway machines." if bindings else
                          "No Hyprland shortcuts could be read; shortcuts can be changed on Sway machines.")
    if message:
        sway_dir = config / "sway"
        paths = [sway_dir / "config", *sorted((sway_dir / "conf.d").glob("*.conf"))]
        bindings = [{"keys": keys, "name": name, "command": command}
                    for keys, name, command in sway_bindings(paths)]
        return bindings, message
    return [], "Sway did not report any shortcuts." if sway else "No keyboard shortcuts were found on this machine."


def fetch_live_bindings(*, fallback_on_empty=False):
    """Read the settings door, falling back to the local read-only inventory."""
    message = None
    try:
        doors = _settings_request(_DOOR_LIST, {})
        routes = doors.get("routes")
        path = "/api/v1/settings/shortcuts/read"
        if not isinstance(routes, list) or path not in routes:
            message = "Shortcut editing is not available on this machine."
        else:
            receipt = _settings_request(path, {})
            values = receipt.get("values")
            bindings = values.get("bindings") if isinstance(values, dict) else None
            if _receipt_ok(receipt) and isinstance(bindings, list) and all(
                isinstance(binding, dict) for binding in bindings
            ):
                if bindings:
                    return bindings, None
                if fallback_on_empty:
                    message = "Showing shortcuts from the local configuration."
            else:
                message = "Settings could not read the current shortcuts."
    except RuntimeError:
        message = "Settings could not reach the shortcut service."
    return _local_bindings(message)


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, GLib, Gtk, Pango

    page = _page(Adw, PLUG)
    notice = _group(Adw, page, "")
    notice.set_description("Reading shortcuts…")
    groups = {}
    read_generation = writes_pending = 0
    read_pending = False
    refresh_queued = False

    settings_set_path = "/api/v1/settings/shortcuts/set"

    def show_binding(row, caps, members):
        detail = _command_caption(members)
        row.set_subtitle(f"<tt>{GLib.markup_escape_text(detail)}</tt>" if detail else "")
        row.set_tooltip_text(detail or None)
        while (child := caps.get_first_child()) is not None:
            caps.remove(child)
        # Use Adwaita's stock keycap styling with our display-only key names.
        # Libadwaita 1.8 moved the style from GtkShortcutLabel's CSS node to its own.
        node = "shortcut-label" if hasattr(Adw, "ShortcutLabel") else "shortcut"
        for binding in members:
            parts = key_parts(_binding_keys(binding))
            if not parts:
                caps.append(Gtk.Label(label="Unbound", halign=Gtk.Align.END, css_classes=["dim-label"]))
                continue
            chord = Gtk.Box(css_name=node, spacing=4, halign=Gtk.Align.END)
            for index, part in enumerate(parts):
                if index:
                    chord.append(Gtk.Label(label="+", css_classes=["dim-label"]))
                chord.append(Gtk.Label(label=part, css_classes=["keycap"]))
            caps.append(chord)

    def show_status(label, message, signal=""):
        text = f"{message}\n{signal}" if signal else message
        label.set_text(text)
        label.set_tooltip_text(text)
        label.set_visible(bool(text))

    def finish_read(generation, result, _error):
        nonlocal groups, read_pending, refresh_queued
        if generation != read_generation:
            return False
        read_pending = False
        if writes_pending:
            refresh_queued = True
            return False
        bindings, message = result if result is not None else ([], "Settings could not read the current shortcuts.")
        for group in groups.values():
            page.remove(group)
        notice.set_description(message or "")
        notice.set_visible(bool(message))
        classified = {title: [] for title in _GROUP_TITLES}
        for members in fold_bindings(bindings):
            classified[_binding_kind(members)].append(members)
        groups = {kind: _group(Adw, page, kind) for kind, actions in classified.items() if actions}

        for kind, members in ((kind, members) for kind, actions in classified.items() for members in actions):
            name = members[0].get("name")
            title = name.strip() if isinstance(name, str) and name.strip() else "Unnamed shortcut"
            row = Adw.ActionRow(title=GLib.markup_escape_text(title), use_markup=True, subtitle_lines=1,
                                focusable=True)
            row.connect("notify::has-focus", lambda focused, _: focused.set_subtitle_lines(0 if focused.has_focus() else 1))
            caps = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, valign=Gtk.Align.CENTER,
                           margin_top=6, margin_bottom=6)
            status_label = Gtk.Label(xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR,
                                     max_width_chars=18, selectable=True,
                                     visible=False, css_classes=["caption"])
            status_label.set_focusable(False)
            row.add_suffix(status_label)
            row.add_suffix(caps)
            show_binding(row, caps, members)
            activity = {"busy": False}
            editable = any(binding.get("editable") is True for binding in members)
            row.set_activatable(editable)
            if editable:
                def open_editor(_row, selected_members=members, selected_row=row,
                                selected_keys=caps, selected_status=status_label,
                                action_title=title, selected_activity=activity):
                    if selected_activity["busy"]:
                        return
                    dialog = Adw.Dialog(title=action_title, content_width=420)
                    toolbar = Adw.ToolbarView()
                    header = Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False)
                    toolbar.add_top_bar(header)
                    content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                                      margin_top=18, margin_bottom=18, margin_start=18, margin_end=18)
                    toolbar.set_content(content)
                    dialog.set_child(toolbar)
                    chooser = None
                    if len(selected_members) > 1:
                        chooser = Gtk.DropDown.new_from_strings([
                            human_keys(_binding_keys(item)) or "(unbound)" for item in selected_members
                        ])
                        content.append(chooser)
                    content.append(Gtk.Label(label="Press the new keys…", xalign=0))
                    capture_entry = Gtk.Entry()
                    capture_entry.set_editable(False)
                    content.append(capture_entry)
                    reset_button = Gtk.Button(label="Reset to default", halign=Gtk.Align.START)
                    content.append(reset_button)
                    cancel_button = Gtk.Button(label="Cancel")
                    save_button = Gtk.Button(label="Save", css_classes=["suggested-action"])
                    header.pack_start(cancel_button)
                    header.pack_end(save_button)
                    save_button.set_sensitive(False)
                    dialog.set_default_widget(save_button)
                    captured: dict[str, str | None] = {"keys": None}
                    unsupported_keys: set[str] = set()
                    unsupported_names = {"Hyper_L", "Hyper_R", "ISO_Level3_Shift", "Mode_switch"}

                    def chosen():
                        return selected_members[chooser.get_selected() if chooser is not None else 0]

                    def selection_changed(*_args):
                        captured["keys"] = None
                        capture_entry.set_text("")
                        save_button.set_sensitive(False)
                        reset_button.set_sensitive(chosen().get("editable") is True)

                    if chooser is not None:
                        chooser.connect("notify::selected", selection_changed)
                    selection_changed()

                    def reject_modifiers():
                        captured["keys"] = None
                        capture_entry.set_text("These modifiers cannot be captured")
                        save_button.set_sensitive(False)

                    def on_key(_controller, keyval, _keycode, state):
                        key_name = Gdk.keyval_name(keyval) or ""
                        if key_name in {"Escape", "Esc"}:
                            dialog.close()
                            return True
                        if key_name in {"Tab", "ISO_Left_Tab"}:
                            return False
                        # GTK4 Entry hands focus to its inner GtkText child.
                        focus = dialog.get_focus()
                        if focus is None or not (focus is capture_entry or focus.is_ancestor(capture_entry)):
                            return False
                        if key_name in unsupported_names:
                            unsupported_keys.add(key_name)
                            reject_modifiers()
                            return True
                        hyper_mask = getattr(Gdk.ModifierType, "HYPER_MASK", 0)
                        super_mask = getattr(Gdk.ModifierType, "SUPER_MASK", 0)
                        meta_mask = getattr(Gdk.ModifierType, "META_MASK", 0)
                        # GTK4 does not expose named Mod2/3/5 masks. Never
                        # silently save a chord when an unsupported bit is set.
                        if (unsupported_keys or int(state) & (0x10 | 0x20 | 0x80 | int(hyper_mask))
                                or (state & meta_mask and not state & super_mask)):
                            reject_modifiers()
                            return True
                        if key_name in {
                            "Shift_L", "Shift_R", "Control_L", "Control_R",
                            "Alt_L", "Alt_R", "Meta_L", "Meta_R", "Super_L", "Super_R",
                            "Hyper_L", "Hyper_R", "ISO_Level3_Shift", "Mode_switch",
                            "Caps_Lock", "Num_Lock",
                        }:
                            return True
                        modifiers = []
                        if state & Gdk.ModifierType.CONTROL_MASK:
                            modifiers.append("Control")
                        if state & Gdk.ModifierType.ALT_MASK:
                            modifiers.append("Mod1")
                        if state & Gdk.ModifierType.SHIFT_MASK:
                            modifiers.append("Shift")
                        super_mask = getattr(Gdk.ModifierType, "SUPER_MASK", 0)
                        meta_mask = getattr(Gdk.ModifierType, "META_MASK", 0)
                        mod4_mask = getattr(Gdk.ModifierType, "MOD4_MASK", 0)
                        if state & (super_mask | meta_mask | mod4_mask):
                            modifiers.append("Mod4")
                        if not key_name:
                            return False
                        chord = "+".join([*modifiers, key_name])
                        captured["keys"] = chord
                        capture_entry.set_text(human_keys(chord))
                        save_button.set_sensitive(chosen().get("editable") is True)
                        return True

                    def on_key_released(_controller, keyval, _keycode, _state):
                        unsupported_keys.discard(Gdk.keyval_name(keyval) or "")

                    key_controller = Gtk.EventControllerKey.new()
                    key_controller.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
                    key_controller.connect("key-pressed", on_key)
                    key_controller.connect("key-released", on_key_released)
                    dialog.add_controller(key_controller)

                    def submit(to_keys):
                        nonlocal read_generation, read_pending, refresh_queued, writes_pending
                        if not selected_row.get_mapped() or selected_activity["busy"]:
                            return
                        if read_pending:
                            # A read from before this write cannot repaint its result.
                            read_generation += 1
                            read_pending = False
                            refresh_queued = True
                        selected = chosen()
                        original = selected.get("default_keys")
                        if not isinstance(original, str):
                            original = ""
                        selected_activity["busy"] = True
                        writes_pending += 1
                        show_status(selected_status, "")
                        _background(GLib,
                            lambda: _settings_request(settings_set_path, {"from": original, "to": to_keys}),
                            lambda receipt, error: finish_change(selected_members, selected, selected_row,
                                selected_keys, selected_status, selected_activity, original, to_keys, receipt, error))

                    def save(_button):
                        if captured["keys"] and chosen().get("editable") is True:
                            submit(captured["keys"])
                            dialog.close()

                    def reset(_button):
                        if chosen().get("editable") is True:
                            submit(None)
                            dialog.close()

                    def closed(_dialog):
                        if selected_row.get_mapped():
                            selected_row.grab_focus()

                    save_button.connect("clicked", save)
                    reset_button.connect("clicked", reset)
                    cancel_button.connect("clicked", lambda _button: dialog.close())
                    dialog.connect("closed", closed)
                    dialog.set_focus(capture_entry)
                    dialog.present(selected_row)

                row.connect("activated", open_editor)
            groups[kind].add(row)
        return False

    def finish_change(members, binding, row, caps, status_label, activity, default_keys, to_keys,
                      receipt, error):
        nonlocal writes_pending, refresh_queued
        if error or receipt is None:
            show_status(status_label, "Settings could not reach the shortcut service.")
        elif _receipt_ok(receipt):
            current_keys = default_keys if to_keys is None else to_keys
            binding["keys"] = current_keys
            binding["overridden"] = current_keys != default_keys
            show_binding(row, caps, members)
            show_status(status_label, "")
            show_saved_toast(page, "Reset to default" if to_keys is None else "Saved")
        else:
            signal = nullable_signal(receipt.get("first_missing_signal"))
            if isinstance(signal, str) and signal.startswith("shortcuts-key-taken:"):
                message = "Already used by " + signal.split(":", 1)[1]
            else:
                message = {
                    "invalid:to": "That key combination is not valid",
                    "unknown:from": "This shortcut is no longer available",
                    "shortcuts-override-include-absent": "Shortcut editing is not enabled in Sway",
                    "shortcuts-keycode-conflict-unknown": "A keycode shortcut prevents checking for conflicts",
                    "shortcuts-override-cycle": "These shortcuts cannot be swapped directly",
                    "shortcuts-override-unmanaged": "The shortcut file contains unsupported changes",
                    "shortcuts-orphaned-override": "A saved shortcut no longer has a default",
                    "sway-reload-failed": "Sway could not apply the shortcut",
                    "sway-session-unavailable": "Sway is not available",
                }.get(signal, "Change refused")
            show_status(status_label, message, signal)
        activity["busy"] = False
        writes_pending -= 1
        if not writes_pending and refresh_queued:
            refresh_queued = False
            if page.get_mapped():
                on_map(page)
        return False

    def on_map(_page):
        nonlocal read_generation, read_pending, refresh_queued
        if writes_pending:
            refresh_queued = True
            return
        read_generation += 1
        generation = read_generation
        read_pending = True
        _background(GLib, fetch_live_bindings, lambda result, error: finish_read(generation, result, error))

    page.connect("map", on_map)
    return page
