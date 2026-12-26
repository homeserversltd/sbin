"""Packages pane assembly and window lifecycle."""
from __future__ import annotations

from dataclasses import dataclass, field
from ._packages_lists import PackageLists
from ._packages_transactions import PackageTransactions


@dataclass
class PackagesViewState:
    alive: bool = False
    epoch: int = 0
    search_gen: int = 0
    list_gen: int = 0
    search_timer: int = 0
    poll_timer: int = 0
    polling: bool = False
    busy: bool = False
    scope: str = 'all'
    tier: str = 'user'
    counts: dict[str, Any] = field(default_factory=dict)
    truncated: bool = False
    tx: dict[str, Any] = field(default_factory=dict)
    last_tx: Any = None
    error: str = ''
    interrupted: bool = False
    dialogs: set[Any] = field(default_factory=set)
    window: Any = None
    keys: Any = None
    view_mode: str = 'split'
    saved_pos: Any = None
    mutating: int = 0
    confirming: bool = False
    deferred_error: str = ''
    task_sheet: tuple[Any, Any, Any] | None = None


class PackagesController(PackageLists, PackageTransactions):
    def build(self):
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango
        self.Adw = Adw
        self.GLib = GLib
        self.Gdk = Gdk
        self.Gio = Gio
        self.Gtk = Gtk
        self.Pango = Pango

        self.root = self.Adw.ToastOverlay()
        self.body = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, hexpand=True, vexpand=True)
        self.root.set_child(self.body)
        self.banner = self.Adw.Banner(revealed=False)
        self.body.append(self.banner)
        self.state = PackagesViewState()
        self.tasks = self.Gtk.Button(visible=False, valign=self.Gtk.Align.CENTER)
        self.view_btn = self.Gtk.Button.new_from_icon_name("view-dual-symbolic")
        self.view_btn.set_focus_on_click(False)
        self.refresh = self.Gtk.Button.new_from_icon_name("view-refresh-symbolic")
        self.refresh.set_tooltip_text("Refresh package catalog")
        self.root.header_buttons = (self.tasks, self.view_btn, self.refresh)

        from ._packages_item import PkgItem
        self.item_type = PkgItem
        self.build_lists()
        self.connect_page()
        return self.root

    def connect_page(self):
        self.banner.connect("button-clicked", self.banner_clicked)
        self.tasks.connect("clicked", self.log_dialog)
        self.refresh.connect("clicked", self.refresh_catalog)
        self.bulk.connect("clicked", self.bulk_action)
        self.search.connect("changed", self.queue_search)
        self.views = {
            "split": ("Split", "available"),
            "available": ("Available only", "installed"),
            "installed": ("Installed only", "split"),
        }

        self.update_view_tooltip()
        self.view_btn.connect("clicked", self.cycle_view)

        self.root.connect("map", self.mapped)
        self.root.connect("unmap", self.unmapped)

    def bulk_action(self, *_):
        if self.state.tier == "orphans":
            self.simulate("autoremove", [])
        elif self.state.tier == "configs" and not self.state.truncated:
            self.simulate("purge", [self.installed[0].get_item(i).data["name"] for i in range(self.installed[0].get_n_items())])

    def inside(self, focus, widget):
        return focus is not None and (focus == widget or focus.is_ancestor(widget))

    def update_view_tooltip(self):
        label, next_mode = self.views[self.state.view_mode]
        self.view_btn.set_tooltip_text(f"View: {label} (click for {self.views[next_mode][0]})")

    def restore_split(self):
        if self.state.view_mode != "split":
            return
        if self.state.saved_pos:
            self.paned.set_position(self.state.saved_pos)
        elif self.state.alive and self.paned.get_height() > 1:
            self.paned.set_position(int(self.paned.get_height() * .52))

    def cycle_view(self, _button):
        current = self.state.view_mode
        if current == "split" and self.paned.get_position() > 0:
            self.state.saved_pos = self.paned.get_position()
        mode = self.views[current][1]
        self.state.view_mode = mode
        focus = self.state.window.get_focus() if self.state.window else None
        in_top = self.inside(focus, self.searchbar) or self.inside(focus, self.available[5])
        in_bottom = self.inside(focus, self.bottom)
        self.searchbar.set_visible(mode != "installed")
        self.available[5].set_visible(mode != "installed")
        self.bottom.set_visible(mode != "available")
        if mode == "available" and in_bottom:
            self.search.grab_focus()
        elif mode == "installed" and in_top:
            self.tiers.grab_focus()
        elif mode == "split":
            self.restore_split()
        self.update_view_tooltip()

    def key_pressed(self, _controller, key, _code, mods):
        window = self.state.window
        focus = window.get_focus() if window else None
        in_search = self.inside(focus, self.search)
        alt = mods & self.Gdk.ModifierType.ALT_MASK
        if alt and key in (self.Gdk.KEY_Down, self.Gdk.KEY_KP_Down):
            if not self.bottom.get_visible() or not self.installed[0].get_n_items():
                return False
            view = self.installed[3]
            view.grab_focus()
            self.installed[1].set_selected(0)
            view.scroll_to(0, self.Gtk.ListScrollFlags.FOCUS | self.Gtk.ListScrollFlags.SELECT, None)
            return True
        if alt and self.bottom.get_visible():
            tier = {
                self.Gdk.KEY_1: "user", self.Gdk.KEY_KP_1: "user",
                self.Gdk.KEY_2: "orphans", self.Gdk.KEY_KP_2: "orphans",
                self.Gdk.KEY_3: "configs", self.Gdk.KEY_KP_3: "configs",
                self.Gdk.KEY_4: "core", self.Gdk.KEY_KP_4: "core",
            }.get(key)
            if tier is not None:
                self.select_tier(tier)
                return True
        if in_search and key in (self.Gdk.KEY_Down, self.Gdk.KEY_KP_Down):
            if self.available[0].get_n_items():
                self.available[3].grab_focus()
                self.available[3].scroll_to(0, self.Gtk.ListScrollFlags.FOCUS | self.Gtk.ListScrollFlags.SELECT, None)
            return True
        if in_search and key == self.Gdk.KEY_Escape and self.search.get_text():
            self.search.set_text("")
            return True
        if key in (self.Gdk.KEY_p, self.Gdk.KEY_P) and alt:
            collection = self.installed if self.inside(focus, self.installed[3]) else self.available if self.inside(focus, self.available[3]) else None
            item = collection[1].get_selected_item() if collection else None
            if item:
                self.details(item.data)
                return True
        if key in (self.Gdk.KEY_Return, self.Gdk.KEY_KP_Enter) and self.inside(focus, self.available[3]):
            item = self.available[1].get_selected_item()
            if item and not item.data.get("installed"):
                self.simulate("install", [item.data.get("name")])
                return True
        home = (self.Gdk.KEY_Home, self.Gdk.KEY_KP_Home)
        end = (self.Gdk.KEY_End, self.Gdk.KEY_KP_End)
        up = (self.Gdk.KEY_Page_Up, self.Gdk.KEY_KP_Page_Up)
        down = (self.Gdk.KEY_Page_Down, self.Gdk.KEY_KP_Page_Down)
        if in_search and key in home + end:
            # Consume here and preserve the native text cursor; the shell's
            # older window capture would otherwise scroll the first pane.
            self.search.set_position(0 if key in home else -1)
            return True
        mode = self.state.view_mode
        single_header = mode != "split" and focus in self.root.header_buttons
        if key in home + end + up + down and (self.inside(focus, self.body) or single_header):
            use_installed = mode == "installed" or (mode == "split" and self.inside(focus, self.bottom))
            scroll = self.installed[4] if use_installed else self.available[4]
            adjustment = scroll.get_vadjustment()
            lower = adjustment.get_lower()
            maximum = max(lower, adjustment.get_upper() - adjustment.get_page_size())
            value = lower if key in home else maximum if key in end else adjustment.get_value() + (-1 if key in up else 1) * adjustment.get_page_increment()
            adjustment.set_value(max(lower, min(maximum, value)))
            return True
        return False

    def mapped(self, *_):
        self.state.alive = True
        self.state.epoch += 1
        if self.state.deferred_error:
            self.set_error(self.state.deferred_error)
            self.state.deferred_error = ""
        window = self.root.get_root()
        if isinstance(window, self.Gtk.Window):
            keys = self.Gtk.EventControllerKey.new()
            keys.set_propagation_phase(self.Gtk.PropagationPhase.CAPTURE)
            keys.connect("key-pressed", self.key_pressed)
            window.add_controller(keys)
            self.state.keys, self.state.window = keys, window
        if not self.paned.get_property("position-set"):
            self.GLib.idle_add(self.restore_split)
        self.queue_search()
        self.read_installed()
        self.poll_status()

    def unmapped(self, *_):
        self.state.alive = False
        self.state.epoch += 1
        self.state.polling = False
        self.state.busy = False
        self.state.confirming = False
        for name in ("search_timer", "poll_timer"):
            if getattr(self.state, name):
                self.GLib.source_remove(getattr(self.state, name))
                setattr(self.state, name, 0)
        if self.state.window and self.state.keys:
            self.state.window.remove_controller(self.state.keys)
        self.state.window = self.state.keys = None
        for sheet in tuple(self.state.dialogs):
            sheet.close()
        self.state.dialogs.clear()
