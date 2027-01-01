"""Read-only visual key map for the Settings header."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass

from agathodaimon.lib.sway_bindings import human_keys, key_parts, last_key

from .shortcuts import (
    _GROUP_TITLES, _binding_keys, _binding_kind, fetch_live_bindings, fold_bindings,
)

PLUG = None

# Physical positions only. Actions, chords and layers are projected from the read.
_KEY_ROWS = (
    tuple((key, 2) for key in ("Esc", *"1234567890", "minus", "equal")) + (("BackSpace", 4),),
    (("Tab", 3),) + tuple((key, 2) for key in (*"QWERTYUIOP", "bracketleft", "bracketright")) + (("backslash", 3),),
    (("Caps_Lock", 4),) + tuple((key, 2) for key in (*"ASDFGHJKL", "semicolon", "apostrophe")) + (("Enter", 4),),
    (("Shift", 3),) + tuple((key, 2) for key in (*"ZXCVBNM", "comma", "period", "slash"))
    + (("Shift_R", 3), ("Up", 2), ("Delete", 2)),
    (("Ctrl", 3), ("Super", 3), ("Alt", 3), ("Space", 12), ("AltGr", 3),
     ("Left", 2), ("Down", 2), ("Right", 2)),
)
_MODIFIERS = ("Super", "Ctrl", "Alt", "Shift", "AltGr", "Meta", "Hyper")
_MODIFIER_KEYSYMS = {
    side for name in ("Shift", "Control", "Alt", "Super", "Meta", "Hyper")
    for side in (name + "_L", name + "_R")
} | {"Caps_Lock", "Num_Lock", "Scroll_Lock", "Shift_Lock", "ISO_Level3_Shift", "ISO_Level5_Shift", "Mode_switch"}
_KEY_LABELS = {
    "minus": "−", "equal": "=", "BackSpace": "⌫", "bracketleft": "[", "bracketright": "]", "backslash": "\\",
    "Caps_Lock": "Caps", "semicolon": ";", "apostrophe": "’", "comma": ",", "period": ".", "slash": "/",
    "Left": "←", "Right": "→", "Up": "↑", "Down": "↓", "Shift_R": "Shift", "Delete": "Del",
}
_GRID_KEYS = {key.casefold(): key for row in _KEY_ROWS for key, _ in row}
_GRID_KEYS["shift_l"] = "Shift"
_SPECIAL = "Media & Special"
_PRIMARY_LAYERS = ("Super", "Super+Shift", "Super+Ctrl", "Alt", _SPECIAL)
_MORE = "More"


def dismisses_on_key(name: str | None) -> bool:
    return name not in _MODIFIER_KEYSYMS


@dataclass(frozen=True)
class Chord:
    label: str
    cap: str | None
    layer: str
    custom: bool
    action: str
    alternates: tuple[str, ...]


def _action_name(members):
    for field in ("name", "command"):
        value = members[0].get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "Unnamed Shortcut"


def _title_action(action):
    return " ".join(word if word.isupper() else word.capitalize() for word in action.split())


def _chord_label(binding):
    return human_keys(_binding_keys(binding)) or "Unbound"


def project_bindings(bindings):
    """Return per-layer chords and an action legend without dropping any rows."""
    layers = {}
    legend = {title: [] for title in _GROUP_TITLES}
    for members in fold_bindings(bindings):
        action = _action_name(members)
        labels = tuple(dict.fromkeys(_chord_label(row) for row in members))
        name = members[0].get("name")
        title = _title_action(action) if isinstance(name, str) and name.strip() else _short_action(action)
        legend[_binding_kind(members)].append((title, labels))
        for row in members:
            keys = _binding_keys(row)
            parts = key_parts(keys)
            raw = last_key(keys).casefold()
            mods = set(parts[:-1])
            cap = _GRID_KEYS.get(parts[-1].casefold()) if parts and row.get("type") != "bindcode" else None
            if row.get("type") != "bindcode" and (raw.startswith("xf86") or raw == "print"):
                layer, cap = _SPECIAL, parts[-1]
            elif mods <= set(_MODIFIERS):
                layer = "+".join(mod for mod in _MODIFIERS if mod in mods) or "No modifiers"
            else:
                layer = "Other"
            label = _chord_label(row)
            layers.setdefault(layer, []).append(Chord(
                label, cap, layer, row.get("overridden") is True, action,
                tuple(other for other in labels if other != label),
            ))
    tabs = {name: layers[name] for name in _PRIMARY_LAYERS if name in layers}
    more = [chord for name, chords in layers.items() if name not in tabs for chord in chords]
    if more:
        tabs[_MORE] = more
    return tabs, {group: rows for group, rows in legend.items() if rows}


def _short_action(action):
    """Compact a human action, never a chord or a shell command."""
    name = " ".join(action.casefold().split())
    if name == "play/pause":
        return "Play/Pause"
    if not re.fullmatch(r"[\w +−↑↓←→-]+", name) or "exec" in name.split() or name.startswith("unnamed "):
        return "Shortcut"
    if match := re.fullmatch(r"(move window to )?workspace (\d+)", name):
        return f"{'To' if match[1] else 'WS'} {match[2]}"
    if match := re.fullmatch(r"(focus|move)(?: window)? (left|right|up|down|above|below)", name):
        arrow = {"left": "←", "right": "→", "up": "↑", "down": "↓", "above": "↑", "below": "↓"}[match[2]]
        return f"{match[1].title()} {arrow}"
    if match := re.fullmatch(r"make window (narrower|wider|shorter|taller)", name):
        return "Narrow" if match[1] == "narrower" else match[1].title()
    if match := re.fullmatch(r"(next|previous) (window|workspace)", name):
        return f"{'Next' if match[1] == 'next' else 'Prev'} {'Win' if match[2] == 'window' else 'WS'}"
    if match := re.fullmatch(r"move window to (next|previous) workspace", name):
        return "To Next" if match[1] == "next" else "To Prev"
    if "screenshot" in name or "screen capture" in name:
        return "Win Shot" if "window" in name else "Full Shot" if "full" in name else "Shot"
    if re.search(r"\b(?:full screen|fullscreen)\b", name):
        return "Full"
    if re.fullmatch(r"(?:show or hide|toggle) (?:the )?bar", name):
        return "Toggle Bar"
    for term, short in (("volume", "Vol"), ("brightness", "Bright")):
        if term in name:
            if re.search(r"\b(up|raise|increase)\b", name):
                return f"{short} +"
            if re.search(r"\b(down|lower|decrease)\b", name):
                return f"{short} −"
    if re.search(r"\bmute\b", name):
        return "Mic Mute" if "microphone" in name else "Mute"
    name = re.sub(r"^(?:open|launch|start) (?:the )?", "", name)
    short = {"close window": "Close", "kill": "Close", "file manager": "Files",
             "text editor": "Editor", "terminal": "Term", "app launcher": "Launcher",
             "calculator": "Calc", "clipboard": "Clip", "clipboard history": "Clip",
             "lock screen": "Lock", "push to talk": "Talk", "previous track": "Prev Track",
             "resize window with the mouse": "Resize", "move window with the mouse": "Move"}.get(name)
    if short:
        return short
    words = name.split()
    if not words or len(words[0]) > 9:
        return "Shortcut"
    return _title_action(" ".join(words[:2] if len(words) > 1 and len(words[1]) <= 9 else words[:1]))


class _Overlay:
    def __init__(self, opener, open_shortcuts):
        from gi.repository import Adw, Gdk, GLib, Gtk, Pango

        self.Gtk, self.Pango = Gtk, Pango
        window = opener.get_root()
        self.dialog = Adw.Dialog(title="Keybinds",
                                 content_width=min(1140, window.get_width() - 48),
                                 content_height=min(760, window.get_height() - 48),
                                 presentation_mode=Adw.DialogPresentationMode.FLOATING)
        self.layout = Adw.ToolbarView()
        header = Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False)
        close = Gtk.Button(label="Close")
        close.connect("clicked", lambda _button: self.dialog.close())
        header.pack_end(close)
        self.layout.add_top_bar(header)
        hint = self.label("Press any key to close · click a key for details", "dim-label", "caption")
        hint.set_halign(Gtk.Align.CENTER)
        hint.set_margin_bottom(8)
        self.layout.add_bottom_bar(hint)
        self.dialog.set_child(self.layout)
        self.dialog.set_focus(close)

        scroller = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                      propagate_natural_height=False)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                            margin_top=14, margin_bottom=18, margin_start=16, margin_end=16)
        self.body.append(self.label("Reading shortcuts…"))
        scroller.set_child(self.body)
        self.layout.set_content(scroller)

        def key_pressed(_controller, keyval, _keycode, _state):
            if not dismisses_on_key(Gdk.keyval_name(keyval)):
                return False
            self.dialog.close()
            return True

        keys = Gtk.EventControllerKey(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        keys.connect("key-pressed", key_pressed)
        self.dialog.add_controller(keys)

        # Adwaita 1.7's floating scrim blocks input but does not close the dialog.
        # Capture within the overlay, without relying on Adwaita's private tree.
        def outside_pressed(gesture, _count, x, y):
            if window.get_visible_dialog() != self.dialog or not self.layout.get_mapped():
                return
            target = self.dialog.pick(x, y, Gtk.PickFlags.DEFAULT)
            if target is None or (target != self.layout and not target.is_ancestor(self.layout)):
                gesture.set_state(Gtk.EventSequenceState.CLAIMED)
                self.dialog.close()

        outside = Gtk.GestureClick(button=1, propagation_phase=Gtk.PropagationPhase.CAPTURE,
                                   propagation_limit=Gtk.PropagationLimit.NONE)
        outside.connect("pressed", outside_pressed)
        self.dialog.add_controller(outside)

        self.edit_requested = False
        self.closed = False

        def closed(_dialog):
            self.closed = True
            opener.remove_css_class("suggested-action")
            if not opener.get_mapped():
                return
            if self.edit_requested:
                open_shortcuts()
            else:
                opener.grab_focus()

        self.dialog.connect("closed", closed)
        opener.add_css_class("suggested-action")
        opener.grab_focus()
        self.dialog.present(opener)

        def read():
            try:
                bindings, message = fetch_live_bindings(fallback_on_empty=True)
            except (OSError, UnicodeError):
                bindings, message = [], None
            GLib.idle_add(self.render, bindings, message)

        threading.Thread(target=read, daemon=True).start()

    def label(self, text, *classes):
        return self.Gtk.Label(label=text, xalign=0, wrap=True, css_classes=list(classes))

    def flow(self):
        return self.Gtk.FlowBox(selection_mode=self.Gtk.SelectionMode.NONE,
                                column_spacing=6, row_spacing=4, max_children_per_line=16)

    @staticmethod
    def clear(box):
        while (child := box.get_first_child()) is not None:
            box.remove(child)

    def render(self, bindings, message):
        if self.closed:
            return False
        Gtk = self.Gtk
        self.clear(self.body)
        if not bindings:
            self.body.append(self.label("No shortcuts could be read right now.", "dim-label"))
            return False
        layers, legend = project_bindings(bindings)
        if message:
            self.body.append(self.label(message, "dim-label"))
        tabs = Gtk.Box(spacing=8, halign=Gtk.Align.CENTER)
        self.body.append(tabs)
        self.keyboard = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.body.append(self.keyboard)
        self.inspector = Gtk.Box(spacing=10, css_classes=["keybind-inspector"])
        readout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3, hexpand=True)
        self.inspector_action = self.label("", "heading")
        self.inspector_keys = self.label("", "caption")
        readout.append(self.inspector_action)
        readout.append(self.inspector_keys)
        self.inspector.append(readout)
        self.custom = self.label("Custom", "keybind-chip")
        self.custom.set_valign(Gtk.Align.CENTER)
        self.inspector.append(self.custom)
        edit = Gtk.Button(label="Edit in Shortcuts →", valign=Gtk.Align.CENTER)

        def jump(_button):
            self.edit_requested = True
            self.dialog.close()

        edit.connect("clicked", jump)
        self.inspector.append(edit)
        self.body.append(self.inspector)

        initial = "Super" if "Super" in layers else max(layers, key=lambda name: len(layers[name]))
        first = None
        for name in layers:
            tab = Gtk.ToggleButton(label=name, css_classes=["keybind-layer"])
            if first is None:
                first = tab
            else:
                tab.set_group(first)
            tab.connect("toggled", lambda button, name=name: self.show_layer(name, layers[name])
                        if button.get_active() else None)
            tabs.append(tab)
            if name == initial:
                tab.set_active(True)

        self.body.append(self.label("All shortcuts", "heading"))
        groups = self.flow()
        groups.set_max_children_per_line(2)
        groups.set_homogeneous(True)
        for category, actions in legend.items():
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4,
                             css_classes=["keybind-inspector"])
            column.append(self.label(category, "heading"))
            for action, chords in actions:
                line = self.label(f"{action}  ·  {', '.join(chords)}", "caption")
                line.set_wrap_mode(self.Pango.WrapMode.WORD_CHAR)
                line.set_max_width_chars(44)
                column.append(line)
            groups.append(column)
        self.body.append(groups)
        return False

    def inspect(self, chords):
        actions = dict.fromkeys(chord.action for chord in chords)
        details = dict.fromkeys(chord.label + (" · also " + ", ".join(chord.alternates)
                                             if chord.alternates else "") for chord in chords)
        self.inspector_action.set_text(" / ".join(actions))
        self.inspector_keys.set_text("\n".join(details))
        self.custom.set_visible(any(chord.custom for chord in chords))

    def interactive(self, button, chords):
        button.set_tooltip_text("\n".join(f"{chord.label} — {chord.action}" for chord in chords))
        button.connect("clicked", lambda _button: self.inspect(chords))
        hover = self.Gtk.EventControllerMotion()
        hover.connect("enter", lambda *_args: self.inspect(chords))
        button.add_controller(hover)

    def keycap(self, key, chords, active_modifier=False):
        Gtk = self.Gtk
        cap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, valign=Gtk.Align.CENTER, spacing=2)
        glyph = _KEY_LABELS.get(key, key)
        top = Gtk.Label(label=glyph, justify=Gtk.Justification.CENTER, wrap=True,
                        css_classes=["keybind-key-name"])
        if any(chord.custom for chord in chords):
            cap.add_css_class("keybind-custom")
        cap.append(top)
        if chords:
            action = Gtk.Label(label=_short_action(chords[0].action), wrap=True,
                               wrap_mode=self.Pango.WrapMode.WORD_CHAR,
                               justify=Gtk.Justification.CENTER, css_classes=["keybind-action"])
            cap.append(action)
            style = "keybind-mod-active" if active_modifier else "keybind-lit"
            widget = Gtk.Button(child=cap, css_classes=["keybind-cap", style])
            self.interactive(widget, chords)
        else:
            style = "keybind-mod-active" if active_modifier else "keybind-unbound"
            widget = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, css_classes=["keybind-cap", style])
            cap.set_vexpand(True)
            widget.append(cap)
        return widget

    def show_layer(self, layer, chords):
        Gtk = self.Gtk
        self.clear(self.keyboard)
        mapped, unmapped = {}, []
        for chord in chords:
            if chord.cap is None or layer == _MORE:
                unmapped.append(chord)
            else:
                mapped.setdefault(chord.cap, []).append(chord)
        if layer == _SPECIAL and mapped:
            media = self.flow()
            for key, members in mapped.items():
                media.append(self.keycap(key, members))
            self.keyboard.append(media)

        grid = Gtk.Grid(column_homogeneous=True, column_spacing=3, row_spacing=4)
        active_modifiers = set(layer.split("+"))
        for row, entries in enumerate(_KEY_ROWS):
            column = 0
            for key, span in entries:
                members = mapped.get(key, []) if layer != _SPECIAL else []
                held = ("Shift" if key == "Shift_R" else key) in active_modifiers
                grid.attach(self.keycap(key, members, held), column, row, span, 1)
                column += span
        self.keyboard.append(grid)
        if unmapped:
            overflow = Gtk.Box(spacing=8)
            caption = Gtk.Label(label="Other keys:", valign=Gtk.Align.START, margin_top=6,
                                css_classes=["dim-label", "caption"])
            overflow.append(caption)
            chips = self.flow()
            chips.set_hexpand(True)
            for chord in unmapped:
                button = Gtk.Button(label=chord.label + (" •" if chord.custom else ""),
                                    css_classes=["keybind-chip"])
                self.interactive(button, [chord])
                chips.append(button)
            overflow.append(chips)
            self.keyboard.append(overflow)
        self.inspect([chords[0]])


def build_indicator(open_shortcuts):
    from gi.repository import Adw, Gtk

    button = Gtk.Button(child=Adw.ButtonContent(icon_name="input-keyboard-symbolic", label="Keybinds"),
                        tooltip_text="Show Keybinds")
    button.update_property([Gtk.AccessibleProperty.LABEL], ["Show Keybinds"])

    def clicked(opener):
        window = opener.get_root()
        if window is not None and window.get_visible_dialog() is None:
            _Overlay(opener, open_shortcuts)

    button.connect("clicked", clicked)
    return button
