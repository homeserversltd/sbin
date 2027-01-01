#!/usr/bin/env python3
"""GTK4/libadwaita appliance settings shell with runtime plugs."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.carapace import normalize_profile
from agathodaimon.lib.gtk_plug_registry import (
    PLUGS_DIR, PLUG_KEYS, Plug, discover_plugs, load_plug_asset, ordered_plugs,
)
from agathodaimon.gui.plugs._attendance import GATE
from agathodaimon.gui.plugs._common_widgets import _children_of_type, install_top_toast_overlay, resolve_icon_name
from agathodaimon._nidus.receipt_fields import nullable_signal

NOTIFICATIONS_PLUG = "notifications"
START_PLUG = NOTIFICATIONS_PLUG
MANUAL_MODULE = "manual"
NOESIS_MODULE = "noesis"
PRODUCT_TITLES = {"hometv": "HomeTV", "homesi": "HomeSI", "homeconsole": "HomeConsole", "homeserver": "HomeServer"}


def _profile() -> str:
    try:
        profile = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8")).get("profile")
    except (OSError, ValueError, AttributeError):
        return ""
    normalized = normalize_profile(profile)
    return normalized if isinstance(normalized, str) else ""


def _app_title() -> str:
    return f"{PRODUCT_TITLES.get(_profile(), 'Appliance')} Settings"


def _pack_header_buttons(header: Any, widget: Any) -> bool:
    """A plug may offer top-bar buttons as `widget.header_buttons`; they read left to right."""
    buttons = tuple(getattr(widget, "header_buttons", ()) or ())
    for button in reversed(buttons):
        header.pack_end(button)
    return bool(buttons)


def _toolbar(Adw: Any, header: Any, child: Any) -> Any:
    view = Adw.ToolbarView()
    view.add_top_bar(header)
    view.set_content(child)
    return view


def _gtk() -> tuple[Any, Any, Any, Any]:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk

    return Adw, Gio, GLib, Gtk


def self_check() -> int:
    try:
        registry = discover_plugs()
        ordered = ordered_plugs(registry)
        if len(ordered) != len(registry):
            raise ValueError("plug hierarchy is incomplete")
        slots: dict[tuple[str | None, int], str] = {}
        for plug, _depth in ordered:
            slot = (plug.parent, plug.order)
            if slot in slots:
                raise ValueError(f"{plug.ident} and {slots[slot]} share order {plug.order}")
            slots[slot] = plug.ident
    except Exception as error:
        print(f"plug receipt ok=false error={error}")
        return 1

    gtk_available = True
    gtk_error = ""
    try:
        Adw, _Gio, _GLib, Gtk = _gtk()
        from gi.repository import Gdk
        initialized = Gtk.init_check()
        if isinstance(initialized, tuple):
            initialized = initialized[0]
        gtk_available = bool(initialized) and Gdk.Display.get_default() is not None
        if gtk_available:
            Adw.init()
        else:
            gtk_error = "display-unavailable"
    except Exception as error:
        gtk_available = False
        gtk_error = f"{type(error).__name__}:{error}"

    failed = False
    for plug, depth in ordered:
        widget_state = "not-built"
        if gtk_available:
            try:
                widget = plug.build_widget()
                if not isinstance(widget, Gtk.Widget):
                    raise TypeError("build_widget did not return Gtk.Widget")
                widget_state = type(widget).__name__
            except Exception as error:
                failed = True
                widget_state = f"failed:{type(error).__name__}:{error}"
        else:
            widget_state = f"skipped:{gtk_error}"
        parent = plug.parent if plug.parent is not None else "root"
        print(
            f"plug receipt id={plug.ident} title={plug.title!r} parent={parent} "
            f"order={plug.order} depth={depth} contract=ok widget={widget_state}"
        )
    if not ordered:
        print("plug receipt ok=false error=no-plugs")
        return 1
    return 1 if failed else 0


def _visible_children(widget: Any, Gtk: Any) -> list[Any]:
    if isinstance(widget, Gtk.Stack):
        child = widget.get_visible_child()
        return [child] if child is not None else []
    children = []
    child = widget.get_first_child()
    while child is not None:
        children.append(child)
        child = child.get_next_sibling()
    return children


def _visible_widgets(root: Any, Gtk: Any, *, require_mapped: bool = False):
    if root is None or not root.get_visible() or not root.get_child_visible():
        return
    if require_mapped and not root.get_mapped():
        return
    yield root
    for child in _visible_children(root, Gtk):
        yield from _visible_widgets(child, Gtk, require_mapped=require_mapped)


def _find_visible_scroller(root: Any, Gtk: Any) -> Any | None:
    return next((widget for widget in _visible_widgets(root, Gtk)
                 if isinstance(widget, Gtk.ScrolledWindow)), None)


def _ensure_page_scroller(Gtk: Any, page: Any) -> tuple[Any, Any]:
    scroller = _find_visible_scroller(page, Gtk)
    if scroller is not None:
        return page, scroller
    scroller = Gtk.ScrolledWindow()
    scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
    scroller.set_child(page)
    return scroller, scroller


def _is_descendant(widget: Any, ancestor: Any) -> bool:
    while widget is not None:
        if widget is ancestor:
            return True
        widget = widget.get_parent()
    return False


def _page_focusables(root: Any, Gtk: Any) -> list[Any]:
    scroller = _find_visible_scroller(root, Gtk)
    if scroller is None:
        return []
    widgets = list(_visible_widgets(root, Gtk, require_mapped=True))
    focusables = [widget for widget in widgets
                  if widget is not scroller and not isinstance(widget, Gtk.Scrollbar)
                  and widget.get_focusable() and widget.is_sensitive()]
    scroller.set_focusable(not focusables)
    if focusables:
        return focusables
    return [scroller] if scroller in widgets and scroller.is_sensitive() else []


def _focus_page(root: Any, Gtk: Any) -> bool:
    for widget in _page_focusables(root, Gtk):
        if widget.grab_focus():
            return True
    return False


def _native_horizontal_control(focus: Any, root: Any, Gtk: Any, Adw: Any) -> bool:
    controls = tuple(cls for cls in (
        Gtk.Range, Gtk.DropDown,
        getattr(Adw, "ComboRow", None), getattr(Adw, "SpinRow", None),
        getattr(Adw, "EntryRow", None),
    ) if cls is not None)
    while focus is not None and _is_descendant(focus, root):
        if isinstance(focus, (Gtk.Editable, Gtk.TextView)) or isinstance(focus, controls):
            return True
        if isinstance(focus, Gtk.Label) and focus.get_selectable():
            return True
        if focus is root:
            break
        focus = focus.get_parent()
    return False


def _install_page_keyboard(window: Any, Gtk: Any, Gdk: Any, Adw: Any,
                           get_content: Callable[[], Any], listing: Any = None,
                           get_active_row: Callable[[], Any] | None = None) -> None:
    page_keys = {
        Gdk.KEY_Page_Up, Gdk.KEY_Page_Down, Gdk.KEY_Home, Gdk.KEY_End,
        getattr(Gdk, "KEY_KP_Page_Up", -1), getattr(Gdk, "KEY_KP_Page_Down", -1),
        getattr(Gdk, "KEY_KP_Home", -1), getattr(Gdk, "KEY_KP_End", -1),
    }
    left_keys = {Gdk.KEY_Left, getattr(Gdk, "KEY_KP_Left", -1)}
    right_keys = {Gdk.KEY_Right, getattr(Gdk, "KEY_KP_Right", -1)}
    tab_keys = {Gdk.KEY_Tab, getattr(Gdk, "KEY_ISO_Left_Tab", -1)}
    blocked_tab_modifiers = (Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK |
                             Gdk.ModifierType.SUPER_MASK | Gdk.ModifierType.META_MASK |
                             Gdk.ModifierType.HYPER_MASK)

    def current_row() -> Any:
        return listing.get_selected_row() or (get_active_row() if get_active_row else None)

    def focus_current_row() -> bool:
        row = current_row()
        return bool(row is not None and row.grab_focus())

    def capture(_controller: Any, keyval: int, _keycode: int, _state: Any) -> bool:
        if window.get_visible_dialog() is not None:
            return False
        root = get_content()
        if keyval in page_keys:
            scroller = _find_visible_scroller(root, Gtk) if root is not None else None
            if scroller is not None:
                adjustment = scroller.get_vadjustment()
                lower = adjustment.get_lower()
                maximum = max(lower, adjustment.get_upper() - adjustment.get_page_size())
                if keyval in (Gdk.KEY_Home, getattr(Gdk, "KEY_KP_Home", -1)):
                    adjustment.set_value(lower)
                elif keyval in (Gdk.KEY_End, getattr(Gdk, "KEY_KP_End", -1)):
                    adjustment.set_value(maximum)
                else:
                    step = adjustment.get_page_increment()
                    if step <= 0:
                        step = max(adjustment.get_page_size() * 0.9, 40.0)
                    direction = -1 if keyval in (Gdk.KEY_Page_Up, getattr(Gdk, "KEY_KP_Page_Up", -1)) else 1
                    adjustment.set_value(min(maximum, max(lower, adjustment.get_value() + direction * step)))
            return True
        if listing is None or keyval not in tab_keys:
            return False
        focus = window.get_focus()
        modifiers = _state & blocked_tab_modifiers
        shift = keyval == getattr(Gdk, "KEY_ISO_Left_Tab", -1) or bool(_state & Gdk.ModifierType.SHIFT_MASK)
        if modifiers:
            return False
        if _is_descendant(focus, listing) and not shift:
            _focus_page(root, Gtk)
            return True
        if root is not None and _is_descendant(focus, root) and shift:
            focusables = _page_focusables(root, Gtk)
            if focusables and _is_descendant(focus, focusables[0]):
                focus_current_row()
                return True
        return False

    def bubble(_controller: Any, keyval: int, _keycode: int, _state: Any) -> bool:
        if listing is None or window.get_visible_dialog() is not None:
            return False
        focus = window.get_focus()
        if keyval in right_keys and _is_descendant(focus, listing):
            _focus_page(get_content(), Gtk)
            return True
        root = get_content()
        if keyval in left_keys and root is not None and _is_descendant(focus, root):
            if _native_horizontal_control(focus, root, Gtk, Adw):
                return False
            return focus_current_row()
        return False

    capture_controller = Gtk.EventControllerKey.new()
    capture_controller.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    capture_controller.connect("key-pressed", capture)
    window.add_controller(capture_controller)
    bubble_controller = Gtk.EventControllerKey.new()
    bubble_controller.set_propagation_phase(Gtk.PropagationPhase.BUBBLE)
    bubble_controller.connect("key-pressed", bubble)
    window.add_controller(bubble_controller)


def read_open_gate() -> tuple[bool, bool, bool]:
    """Distinguish an offline read from a receipt reporting unreadable PIN settings."""
    from agathodaimon.gui.plugs._common import _read_gate_status

    try:
        gate = _read_gate_status(timeout=3)
    except RuntimeError:
        return False, False, True
    vault = gate.get("vault")
    pin = gate.get("pin")
    valid = gate.get("ok") is True
    return (valid and isinstance(vault, dict) and vault.get("unlock_required") is True,
            valid and isinstance(pin, dict) and pin.get("pin_required") is True,
            not (valid and isinstance(pin, dict) and pin.get("readable") is False))


def run_application(registry: dict[str, Plug], standalone: str | None, initial_plug: str | None = None) -> int:
    Adw, Gio, GLib, Gtk = _gtk()
    from gi.repository import Gdk

    class SettingsApplication(Adw.Application):
        def __init__(self) -> None:
            suffix = standalone.replace("_", "-") if standalone is not None else "shell"
            super().__init__(application_id=f"com.homeservers.appliance.settings.{suffix}")
            self.registry = registry
            self.standalone = standalone
            self.initial_plug = initial_plug
            self.window = None
            self.pin_required = False
            self.pin_readable = True

        def install_optional_css(self) -> None:
            css_path = os.environ.get("APPLIANCE_SETTINGS_CSS")
            if not css_path or self.window is None:
                return
            provider = Gtk.CssProvider()
            provider.load_from_path(css_path)
            Gtk.StyleContext.add_provider_for_display(
                self.window.get_display(),
                provider,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
            )

        def install_live_theme_css(self) -> None:
            self._theme_css_path = Path.home() / ".config" / "gtk-4.0" / "gtk.css"
            self._theme_css_provider = Gtk.CssProvider()
            self._theme_css_monitors: dict[str, Any] = {}
            self._theme_css_reload_source = 0
            Gtk.StyleContext.add_provider_for_display(
                self.window.get_display(),
                self._theme_css_provider,
                Gtk.STYLE_PROVIDER_PRIORITY_USER + 1,
            )
            self.watch_theme_css_directories()
            self.reload_theme_css()

        def watch_theme_css_directories(self) -> None:
            for directory in (
                self._theme_css_path.parent.parent.parent,
                self._theme_css_path.parent.parent,
                self._theme_css_path.parent,
            ):
                key = str(directory)
                if not directory.is_dir() or key in self._theme_css_monitors:
                    continue
                try:
                    monitor = Gio.File.new_for_path(key).monitor_directory(
                        Gio.FileMonitorFlags.WATCH_MOVES, None
                    )
                    monitor.connect("changed", self.theme_css_changed, directory)
                    self._theme_css_monitors[key] = monitor
                except GLib.Error as error:
                    print(f"GTK theme CSS monitor unavailable: {error}", file=sys.stderr)

        def _cancel_theme_css_monitor(self, directory: Path) -> None:
            monitor = self._theme_css_monitors.pop(str(directory), None)
            if monitor is not None:
                monitor.cancel()

        def theme_css_changed(self, _monitor: Any, file: Any, other_file: Any,
                              _event: Any, directory: Path) -> None:
            paths = {item.get_path() for item in (file, other_file) if item is not None}
            home = self._theme_css_path.parent.parent.parent
            config = self._theme_css_path.parent.parent
            css_directory = self._theme_css_path.parent
            if directory == home:
                if str(config) not in paths:
                    return
                if not config.is_dir():
                    self._cancel_theme_css_monitor(config)
                    self._cancel_theme_css_monitor(css_directory)
            elif directory == config:
                if str(css_directory) not in paths:
                    return
                if not css_directory.is_dir():
                    self._cancel_theme_css_monitor(css_directory)
            elif directory == css_directory:
                if str(self._theme_css_path) not in paths:
                    return
            else:
                return

            self.watch_theme_css_directories()
            if self._theme_css_reload_source:
                GLib.source_remove(self._theme_css_reload_source)
            self._theme_css_reload_source = GLib.timeout_add(100, self.reload_theme_css)

        def reload_theme_css(self) -> bool:
            self._theme_css_reload_source = 0
            try:
                if self._theme_css_path.is_file():
                    self._theme_css_provider.load_from_path(str(self._theme_css_path))
                else:
                    self._theme_css_provider.load_from_data(b"")
            except Exception as error:
                print(f"GTK theme CSS reload failed: {error}", file=sys.stderr)
            return False

        def install_shell_css(self) -> None:
            provider = Gtk.CssProvider()
            css = (
                "windowcontrols > button.close {"
                " background-color: @destructive_bg_color; color: @destructive_fg_color; }"
                """
                .settings-save-toast { border-radius: 999px; padding: 6px 16px; font-weight: 600;
                    background-color: @osd_bg_color; color: @osd_fg_color; }
                .keybind-cap { padding: 3px 2px; min-height: 52px; min-width: 0;
                    border: 2px solid @borders; border-radius: 8px; box-shadow: none; }
                .keybind-key-name { font-weight: bold; font-size: 17px; }
                .keybind-action { font-size: 12px; font-weight: 600; }
                .keybind-custom .keybind-key-name { text-decoration-line: underline; }
                .keybind-unbound { color: @window_fg_color; opacity: 0.58;
                    background: @window_bg_color; }
                .keybind-lit { color: @window_fg_color; background-color: @card_bg_color;
                    background-image: linear-gradient(alpha(@accent_bg_color, 0.16),
                                                      alpha(@accent_bg_color, 0.16));
                    border-color: @accent_bg_color; box-shadow: 0 2px 2px alpha(@window_fg_color, 0.15); }
                .keybind-mod-active, .keybind-layer:checked { background: @accent_bg_color;
                    color: @accent_fg_color; }
                .keybind-lit:hover { box-shadow: 0 0 0 1px @accent_bg_color; }
                .keybind-layer, .keybind-chip { border-radius: 999px;
                    border: 1px solid @borders; padding: 4px 12px; min-height: 24px; }
                .keybind-chip, .keybind-inspector { color: @window_fg_color;
                    background: @card_bg_color; }
                .keybind-inspector { border: 1px solid @borders; border-radius: 10px; padding: 10px; }
                """
            )
            if hasattr(provider, "load_from_string"):
                provider.load_from_string(css)
            else:
                provider.load_from_data(css.encode("utf-8"))
            Gtk.StyleContext.add_provider_for_display(
                self.window.get_display(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

        def do_activate(self) -> None:
            if self.window is not None:
                self.window.present()
                return
            Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.DEFAULT)
            self.window = Adw.ApplicationWindow(application=self)
            self.window.set_title(_app_title())
            self.window.set_default_size(1040, 720)
            self.install_shell_css()
            self.install_live_theme_css()
            self.install_optional_css()
            self.window.present()
            self.read_gate()
            GLib.timeout_add_seconds(300, self.touch_attendance)

        def touch_attendance(self) -> bool:
            if not self.window or not self.window.get_application():
                return False
            if GATE.attendance:
                def touch() -> None:
                    try:
                        GATE.touch()
                    except RuntimeError:
                        pass
                threading.Thread(target=touch, daemon=True).start()
            return True

        def read_gate(self, warning: str = "") -> None:
            def read() -> None:
                GLib.idle_add(self.show_stage, *read_open_gate(), warning)
            threading.Thread(target=read, daemon=True).start()

        def unlock_card(self, instruction: str, caption: str = "") -> Any:
            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                              margin_start=24, margin_end=24, margin_top=24, margin_bottom=24)
            title = Gtk.Label(label=f"Unlock {_app_title()}", wrap=True, justify=Gtk.Justification.CENTER)
            title.add_css_class("title-2")
            content.append(title)
            if instruction:
                content.append(Gtk.Label(label=instruction, wrap=True, justify=Gtk.Justification.CENTER))
            if caption:
                note = Gtk.Label(label=caption, wrap=True, justify=Gtk.Justification.CENTER)
                note.add_css_class("caption")
                note.add_css_class("dim-label")
                content.append(note)
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            card.add_css_class("card")
            card.append(content)
            clamp = Adw.Clamp(maximum_size=420, tightening_threshold=420, valign=Gtk.Align.CENTER,
                              margin_start=16, margin_end=16, margin_top=16, margin_bottom=16,
                              child=card)
            self.window.set_content(clamp)
            return content

        def unlock_form(self, instruction: str, placeholder: str, label: str, warning: str,
                        caption: str = "") -> tuple[Any, Any, Any]:
            content = self.unlock_card(instruction, caption)
            entry = Gtk.PasswordEntry(placeholder_text=placeholder, show_peek_icon=False)
            entry.set_enable_undo(False)
            entry.set_extra_menu(None)
            entry.action_set_enabled("misc.toggle-visibility", False)
            entry.connect("unmap", lambda widget: widget.set_text(""))
            button = Gtk.Button(label=label)
            button.add_css_class("suggested-action")
            status = Gtk.Label(label=warning, wrap=True, justify=Gtk.Justification.CENTER)
            content.append(entry)
            content.append(button)
            content.append(status)
            entry.grab_focus()
            return entry, button, status

        def show_stage(self, required: bool, pin_required: bool, pin_readable: bool, warning: str) -> bool:
            self.pin_required = pin_required
            self.pin_readable = pin_readable
            if not required:
                self.after_vault(warning)
                return False
            entry, button, status = self.unlock_form(
                "Enter your vault password to mount encrypted storage.", "Vault password", "Unlock", warning,
            )

            def finish(receipt: dict[str, Any] | None, error: str) -> bool:
                if receipt is not None and receipt.get("success") is True:
                    message = receipt.get("warning")
                    self.after_vault(message if isinstance(message, str) else "")
                else:
                    message = (receipt.get("message") or nullable_signal(receipt.get("first_missing_signal"))) if receipt is not None else error
                    status.set_text(message if isinstance(message, str) and message else "Unlock refused")
                    entry.set_sensitive(True)
                    button.set_sensitive(True)
                    entry.grab_focus()
                return False

            def submit(_widget: Any) -> None:
                password = entry.get_text()
                if not button.get_sensitive() or not password:
                    return
                entry.set_text("")
                entry.set_sensitive(False)
                button.set_sensitive(False)
                status.set_text("Waiting for system service…")

                def unlock(secret: str) -> None:
                    from agathodaimon.gui.plugs._common import _direct_request
                    try:
                        receipt = _direct_request("/api/v1/storage/vault-unlock/open-the-vault-by-its-passphrase-and-mount-it", "POST",
                                                  {"password": secret}, timeout=300)
                        GLib.idle_add(finish, receipt, "")
                    except RuntimeError as error:
                        GLib.idle_add(finish, None, str(error))
                    finally:
                        secret = ""
                threading.Thread(target=unlock, args=(password,), daemon=True).start()

            entry.connect("activate", submit)
            button.connect("clicked", submit)
            return False

        def after_vault(self, warning: str = "") -> None:
            if not self.pin_readable:
                content = self.unlock_card("")
                error = Gtk.Label(label="PIN settings could not be read on this device.",
                                  wrap=True, justify=Gtk.Justification.CENTER)
                error.add_css_class("error")
                close = Gtk.Button(label="Close Settings")
                close.connect("clicked", lambda _button: self.window.close())
                content.append(error)
                content.append(close)
                return
            if not self.pin_required:
                self.show_settings(warning)
                return
            entry, button, status = self.unlock_form(
                "Enter this device's Appliance PIN.", "Appliance PIN", "Continue", warning,
                "Factory default PIN is 1 until changed in Keys.",
            )

            def finish(error: str) -> bool:
                if not error:
                    self.show_settings(warning)
                else:
                    status.set_text(error)
                    entry.set_sensitive(True)
                    button.set_sensitive(True)
                    entry.grab_focus()
                return False

            def submit(_widget: Any) -> None:
                pin = entry.get_text()
                if not button.get_sensitive() or not pin:
                    return
                entry.set_text("")
                entry.set_sensitive(False)
                button.set_sensitive(False)
                status.set_text("Waiting for system service…")

                def open_attendance(secret: str) -> None:
                    try:
                        GATE.open(secret)
                    except RuntimeError as error:
                        GLib.idle_add(finish, str(error))
                    else:
                        GLib.idle_add(finish, "")
                    finally:
                        secret = ""
                threading.Thread(target=open_attendance, args=(pin,), daemon=True).start()
                pin = ""

            entry.connect("activate", submit)
            button.connect("clicked", submit)

        def set_settings_content(self, child: Any, warning: str) -> None:
            if warning:
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                box.append(Gtk.Label(label=warning, wrap=True))
                child.set_vexpand(True)
                box.append(child)
                child = box
            overlay = Adw.ToastOverlay(child=child)
            self.window.set_content(overlay)

        def show_header_failure(self, button: Any, message: str) -> None:
            button.set_tooltip_text(message)
            if not button.get_mapped():
                return
            overlay = button.get_ancestor(Adw.ToastOverlay)
            if overlay is not None:
                overlay.add_toast(Adw.Toast(title=message))
                return
            alert = Adw.AlertDialog(heading=message)
            alert.add_response("close", "Close")
            alert.set_default_response("close")
            alert.set_close_response("close")
            alert.present(button)

        def show_settings(self, warning: str = "") -> None:
            if self.standalone is not None:
                plug = self.registry[self.standalone]
                widget = plug.build_widget()
                page, _scroller = _ensure_page_scroller(Gtk, widget)
                self.window.set_title(plug.title)
                self.window.set_default_size(760, 780)
                header = Adw.HeaderBar(decoration_layout=":close", show_end_title_buttons=True)
                _pack_header_buttons(header, widget)
                self.set_settings_content(_toolbar(Adw, header, install_top_toast_overlay(Gtk, GLib, page)), warning)
                content = {"root": page}
                _install_page_keyboard(self.window, Gtk, Gdk, Adw, lambda: content["root"])
                return

            split = Adw.NavigationSplitView()
            listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
            listing.set_activate_on_single_click(True)
            listing.add_css_class("navigation-sidebar")
            sidebar_scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                                vscrollbar_policy=Gtk.PolicyType.AUTOMATIC, vexpand=True)
            sidebar_scroll.set_child(listing)
            app_title = _app_title()
            sidebar_bar = Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False)
            sidebar_bar.set_title_widget(Gtk.Box())
            sidebar_page = Adw.NavigationPage.new(_toolbar(Adw, sidebar_bar, sidebar_scroll), app_title)
            split.set_sidebar(sidebar_page)
            rows: dict[Any, Plug] = {}
            display = self.window.get_display()
            sidebar_icons: list[tuple[Any, str]] = []

            first_row = None
            target_ident = self.initial_plug or START_PLUG
            notifications_row = None
            shortcuts_row = None
            notification_model_changed = None
            active = {"row": None, "content": None}
            pages: dict[str, tuple[Any, Any]] = {}
            # Keep inactive pages rooted but unmapped so one-shot reads (such as
            # Fonts) can finish while their page is away.
            parked = Gtk.Box(visible=False)
            settings = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            split.set_vexpand(True)
            settings.append(split)
            settings.append(parked)
            for plug, depth in ordered_plugs(self.registry):
                row = Gtk.ListBoxRow()
                row.set_activatable(True)
                line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                line.set_margin_start(12 + depth * 20)
                line.set_margin_end(12)
                line.set_margin_top(8)
                line.set_margin_bottom(8)
                image = Gtk.Image.new_from_icon_name(resolve_icon_name(display, plug.icon))
                sidebar_icons.append((image, plug.icon))
                line.append(image)
                label = Gtk.Label(label=plug.title, xalign=0)
                label.set_hexpand(True)
                line.append(label)

                row.set_child(line)
                listing.append(row)
                rows[row] = plug

                if plug.ident == NOTIFICATIONS_PLUG:
                    notifications_row = row
                elif plug.ident == "shortcuts":
                    shortcuts_row = row
                if first_row is None or plug.ident == target_ident:
                    first_row = row

            def activate_row(_listing: Any, row: Any) -> None:
                plug = rows.get(row)
                if plug is None:
                    return
                if plug.ident not in pages:
                    widget = (plug.module.build_widget(on_model=notification_model_changed, open_plug=open_plug)
                              if plug.ident == NOTIFICATIONS_PLUG else plug.build_widget())
                    page, _scroller = _ensure_page_scroller(Gtk, widget)
                    content_bar = Adw.HeaderBar(show_start_title_buttons=False, decoration_layout=":close")
                    content_bar.set_title_widget(Gtk.Box())
                    _pack_header_buttons(content_bar, widget)
                    content_view = _toolbar(Adw, content_bar, install_top_toast_overlay(Gtk, GLib, page))
                    pages[plug.ident] = Adw.NavigationPage.new(content_view, plug.title), page
                nav_page, page = pages[plug.ident]
                previous = split.get_content()
                if previous is not nav_page:
                    if nav_page.get_parent() is parked:
                        parked.remove(nav_page)
                    split.set_content(nav_page)
                    if previous is not None:
                        parked.append(previous)
                split.set_show_content(True)
                active["content"] = page
                active["row"] = row

            def open_plug(plug_id: str) -> bool:
                for row, plug in rows.items():
                    if plug.ident != plug_id:
                        continue
                    listing.select_row(row)
                    activate_row(listing, row)
                    if not _focus_page(active["content"], Gtk) and row.get_mapped():
                        row.grab_focus()
                    return True
                return False

            if notifications_row is not None:
                def open_notifications() -> None:
                    listing.select_row(notifications_row)
                    activate_row(listing, notifications_row)

                indicator, notification_model_changed = self.registry[NOTIFICATIONS_PLUG].module.build_indicator(
                    open_notifications,
                )
                sidebar_bar.pack_end(indicator)
            homesi = _profile() == "homesi"
            header_labels: list[tuple[Any, str]] = []

            def pack_labeled_indicator(button: Any) -> None:
                sidebar_bar.pack_end(button)
                content = button.get_child()
                header_labels.append((content, content.get_label()))

            if homesi:
                pack_labeled_indicator(load_plug_asset(PLUGS_DIR / f"{NOESIS_MODULE}.py").build_indicator(
                    self.show_header_failure))
            pack_labeled_indicator(load_plug_asset(PLUGS_DIR / f"{MANUAL_MODULE}.py").build_indicator(
                self.show_header_failure))

            def open_shortcuts() -> None:
                if shortcuts_row is not None:
                    listing.select_row(shortcuts_row)
                    activate_row(listing, shortcuts_row)
                    if not shortcuts_row.get_mapped() or not shortcuts_row.grab_focus():
                        _focus_page(active["content"], Gtk)

            pack_labeled_indicator(load_plug_asset(PLUGS_DIR / "keybinds.py").build_indicator(open_shortcuts))
            sidebar_bar.pack_start(load_plug_asset(PLUGS_DIR / "power.py").build_indicator())
            split.set_sidebar_width_fraction(1 / 3)
            split.set_min_sidebar_width(200)
            split.set_max_sidebar_width(415 if homesi else 340)

            def collapse_header_labels(_breakpoint: Any) -> None:
                for content, _label in header_labels:
                    content.set_label("")

            def restore_header_labels(_breakpoint: Any) -> None:
                for content, label in header_labels:
                    content.set_label(label)

            condition = Adw.BreakpointCondition.parse("max-width: 1180sp" if homesi else "max-width: 960sp")
            breakpoint = Adw.Breakpoint.new(condition)
            breakpoint.connect("apply", collapse_header_labels)
            breakpoint.connect("unapply", restore_header_labels)
            self.window.add_breakpoint(breakpoint)

            # Keep the declared names so switching themes can restore their preferred icons.
            header_icons = {image: (image.get_icon_name(), image.get_icon_name())
                            for image in _children_of_type(sidebar_bar, Gtk.Image) if image.get_icon_name()}

            def refresh_icons(_theme: Any) -> None:
                for image, name in sidebar_icons:
                    image.set_from_icon_name(resolve_icon_name(display, name))
                for image, (original, applied) in header_icons.items():
                    current = image.get_icon_name()
                    if current and current != applied:
                        original = current  # A stateful control can replace its own icon.
                    resolved = resolve_icon_name(display, original)
                    if current and current != resolved:
                        image.set_from_icon_name(resolved)
                    header_icons[image] = original, resolved

            theme = Gtk.IconTheme.get_for_display(display)
            refresh_icons(theme)
            theme_handler = theme.connect("changed", refresh_icons)
            sidebar_bar.connect("unrealize", lambda _bar: theme.disconnect(theme_handler))

            listing.connect("row-activated", activate_row)
            self.window.set_title(app_title)
            self.window.set_default_size(1040, 720)
            self.set_settings_content(settings, warning)
            _install_page_keyboard(
                self.window, Gtk, Gdk, Adw, lambda: active["content"], listing,
                lambda: active["row"],
            )
            if first_row is not None:
                listing.select_row(first_row)
                activate_row(listing, first_row)
            self.window.present()

    app = SettingsApplication()
    return app.run([sys.argv[0]])

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agathodaimon-gui-settings")
    plug_options = parser.add_mutually_exclusive_group()
    plug_options.add_argument("--standalone-plug", metavar="ID")
    plug_options.add_argument("--plug", metavar="ID")
    parser.add_argument("--self-check", action="store_true")

    def refuse_arguments() -> int:
        print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-gui-shell-arguments-invalid",
                          "mutation_performed": False}))
        return 2

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        if exc.code != 2:
            raise
        return refuse_arguments()
    if args.self_check:
        return self_check()
    try:
        registry = discover_plugs()
        if args.standalone_plug is not None and args.standalone_plug not in registry:
            try:
                parser.error(f"unknown plug: {args.standalone_plug}")
            except SystemExit:
                return refuse_arguments()
        if args.plug is not None and args.plug not in registry:
            try:
                parser.error(f"unknown plug: {args.plug}")
            except SystemExit:
                return refuse_arguments()
        return run_application(registry, args.standalone_plug, initial_plug=args.plug)
    except (ImportError, ValueError) as error:
        print(f"agathodaimon-gui-settings: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
