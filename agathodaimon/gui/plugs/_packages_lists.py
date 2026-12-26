"""Package catalog lists, filters and row rendering."""
from __future__ import annotations

import os
from ._common import _receipt_ok
from functools import partial
from ._packages_support import _LIST, _SEARCH, _size


class PackageLists:
    def build_lists(self):
        self.searchbar = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        self.searchbar.set_margin_start(12)
        self.searchbar.set_margin_end(12)
        self.searchbar.set_margin_top(8)
        self.searchbar.set_margin_bottom(8)
        self.search = self.Gtk.SearchEntry(placeholder_text="Search Debian packages, apps, or CLI tools…", hexpand=True)
        self.searchbar.append(self.search)

        scopes, _, _ = self.toggles([("all", "All"), ("apps", "Apps"), ("cli", "CLI")], self.scope_changed)
        self.searchbar.append(scopes)
        self.body.append(self.searchbar)
        self.paned = self.Gtk.Paned(orientation=self.Gtk.Orientation.VERTICAL, hexpand=True, vexpand=True)
        self.paned.set_wide_handle(False)
        self.paned.set_resize_start_child(True)
        self.paned.set_resize_end_child(True)
        self.paned.set_shrink_start_child(False)
        self.paned.set_shrink_end_child(False)
        self.body.append(self.paned)

        self.available = self.make_list()
        self.installed = self.make_list()
        self.available[5].add_named(self.Adw.StatusPage(
            title="Search Debian packages",
            description="Type a package, app, or tool name above to search."), "prompt")
        self.paned.set_start_child(self.available[5])
        self.bottom = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, vexpand=True)
        tierbar = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        tierbar.set_margin_start(12)
        tierbar.set_margin_end(12)
        tierbar.set_margin_top(8)
        tierbar.set_margin_bottom(8)
        self.tiers, self.rename_tier, self.select_tier = self.toggles([
            ("user", "Installed by You (0)"), ("orphans", "Orphans (0)"),
            ("configs", "Configs (0)"), ("core", "Core (0)"),
        ], self.tier_changed)
        tierbar.append(self.tiers)
        self.bulk = self.Gtk.Button(visible=False, halign=self.Gtk.Align.END, hexpand=True)
        tierbar.append(self.bulk)
        self.bottom.append(tierbar)
        self.bottom.append(self.installed[5])
        self.paned.set_end_child(self.bottom)

        for collection, below in ((self.available, False), (self.installed, True)):
            collection[2].connect("setup", self.row_setup)
            collection[2].connect("bind", self.row_bind, below)
            activated = partial(self.activate_package, collection, below)
            collection[3].connect("activate", activated)

    def toggles(self, entries, changed):
        if hasattr(self.Adw, "ToggleGroup"):
            group = self.Adw.ToggleGroup()
            for key, label in entries:
                group.add(self.Adw.Toggle(name=key, label=label))
            group.set_active_name(entries[0][0])
            group.connect("notify::active-name", lambda g, _p: changed(g.get_active_name()))
            return group, partial(self.rename_toggle, group), group.set_active_name
        box = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL)
        box.add_css_class("linked")
        buttons = {}
        first = None
        for key, label in entries:
            button = self.Gtk.ToggleButton(label=label)
            if first is None:
                first = button
            else:
                button.set_group(first)
            buttons[key] = button
            box.append(button)
            button.connect("toggled", lambda b, k=key: changed(k) if b.get_active() else None)
        first.set_active(True)
        return (box, lambda key, label: buttons[key].set_label(label),
                lambda key: buttons[key].set_active(True))

    def rename_toggle(self, group, key, label):
        group.get_toggle_by_name(key).set_label(label)

    def scope_changed(self, value):
        if value:
            self.state.scope = value
            if self.state.alive:
                self.queue_search()

    def make_list(self):
        store = self.Gio.ListStore.new(self.item_type)
        selection = self.Gtk.SingleSelection.new(store)
        selection.set_autoselect(False)
        selection.set_can_unselect(True)
        factory = self.Gtk.SignalListItemFactory()
        view = self.Gtk.ListView.new(selection, factory)
        view.add_css_class("rich-list")
        view.set_single_click_activate(True)
        scroll = self.Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroll.set_policy(self.Gtk.PolicyType.NEVER, self.Gtk.PolicyType.AUTOMATIC)
        scroll.set_child(view)
        stack = self.Gtk.Stack(hexpand=True, vexpand=True)
        stack.add_named(scroll, "list")
        stack.add_named(self.Adw.StatusPage(title="Loading…"), "loading")
        stack.add_named(self.Adw.StatusPage(title="No packages found"), "empty")
        err = self.Adw.StatusPage(title="Packages could not be read")
        stack.add_named(err, "error")
        # Let the shell find the page's own scroller before it is mapped.
        stack.set_visible_child_name("list")
        return store, selection, factory, view, scroll, stack, err

    def tier_changed(self, value):
        if value:
            self.state.tier = value
            if self.state.alive:
                self.read_installed()

    def icon(self, image, data):
        path, name = data.get("icon_path"), data.get("icon_name")
        if isinstance(path, str) and os.path.isfile(path):
            image.set_from_gicon(self.Gio.FileIcon.new(self.Gio.File.new_for_path(path)))
        elif isinstance(name, str) and self.Gtk.IconTheme.get_for_display(image.get_display()).has_icon(name):
            image.set_from_icon_name(name)
        elif data.get("is_app"):
            image.set_from_icon_name("application-x-executable-symbolic")
        elif data.get("section") in ("utils", "shells"):
            image.set_from_icon_name("utilities-terminal-symbolic")
        else:
            image.set_from_icon_name("package-x-generic-symbolic")

    def row_setup(self, _factory, item):
        row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=10)
        for edge in ("top", "bottom", "start", "end"):
            getattr(row, "set_margin_" + edge)(8)
        image = self.Gtk.Image(pixel_size=32)
        row.append(image)
        column = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        line = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=6)
        title = self.Gtk.Label(xalign=0, ellipsize=self.Pango.EllipsizeMode.END)
        title.add_css_class("heading")
        name = self.Gtk.Label(xalign=0, ellipsize=self.Pango.EllipsizeMode.END)
        name.add_css_class("monospace")
        name.add_css_class("dim-label")
        version = self.Gtk.Label(xalign=0)
        version.add_css_class("caption")
        version.add_css_class("dim-label")
        size = self.Gtk.Label(xalign=0)
        size.add_css_class("numeric")
        size.add_css_class("dim-label")
        for widget in (title, name, version, size):
            line.append(widget)
        column.append(line)
        summary = self.Gtk.Label(xalign=0, ellipsize=self.Pango.EllipsizeMode.END, max_width_chars=40)
        summary.add_css_class("dim-label")
        column.append(summary)
        row.append(column)
        controls = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=6, valign=self.Gtk.Align.CENTER)
        row.append(controls)
        item.set_child(row)
        item.parts = (image, title, name, version, size, summary, controls)

    def row_bind(self, _factory, item, is_installed):
        data = item.get_item().data
        image, title, name, version, size, summary, controls = item.parts
        while controls.get_first_child():
            controls.remove(controls.get_first_child())
        self.icon(image, data)
        pkg = str(data.get("name") or "")
        display = str(data.get("display_name") or pkg)
        title.set_text(display)
        name.set_text(pkg)
        name.set_visible(is_installed or display.casefold() != pkg.casefold())
        version.set_text(str(data.get("version") or ""))
        size.set_text(_size(data.get("installed_size_kb")))
        summary.set_text(str(data.get("summary") or ""))
        tx = self.state.tx
        if tx.get("active") and (pkg == tx.get("current_package") or pkg in (tx.get("packages") or [])):
            spinner = self.Adw.Spinner() if hasattr(self.Adw, "Spinner") else self.Gtk.Spinner(spinning=True)
            controls.append(spinner)
            controls.append(self.text_label(f"{tx.get('percent') or 0:.0f}%", "caption"))
            return
        if is_installed and data.get("desktop_id"):
            launch = self.Gtk.Button(label="Launch")
            launch.add_css_class("flat")
            launch.connect("clicked", lambda *_: self.launch_app(data))
            controls.append(launch)
        if data.get("protected"):
            button = self.Gtk.Button(sensitive=False)
            protected = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=4)
            protected.append(self.Gtk.Image.new_from_icon_name("changes-prevent-symbolic"))
            protected.append(self.Gtk.Label(label="Protected"))
            button.set_child(protected)
            button.set_tooltip_text(str(data.get("protected_reason") or "This package protects the system."))
        elif is_installed:
            action = "purge" if self.state.tier == "configs" else "remove"
            button = self.Gtk.Button(label="Purge" if action == "purge" else "Remove")
            button.add_css_class("destructive-action")
            button.connect("clicked", lambda *_: self.simulate(action, [pkg]))
        elif data.get("installed"):
            button = self.Gtk.Button(label="Installed", sensitive=False)
            button.add_css_class("flat")
        else:
            button = self.Gtk.Button(label="Install")
            button.add_css_class("suggested-action")
            button.connect("clicked", lambda *_: self.simulate("install", [pkg]))
        button.set_sensitive(button.get_sensitive() and not self.state.busy and not self.state.mutating and not self.state.confirming and not tx.get("active"))
        controls.append(button)

    def activate_package(self, c, is_installed, _view, pos):
        item = c[0].get_item(pos)
        if item:
            data = dict(item.data)
            if is_installed and data.get("tier") != "configs":
                data["installed"] = True
            self.details(data)

    def update_store(self, collection, items):
        store = collection[0]
        store.splice(0, store.get_n_items(), [self.item_type(x) for x in items if isinstance(x, dict)])
        collection[5].set_visible_child_name("list" if store.get_n_items() else "empty")

    def rerender(self):
        for collection in (self.available, self.installed):
            store = collection[0]
            previous = collection[5].get_visible_child_name()
            selected = collection[1].get_selected_item()
            selected_name = selected.data.get("name") if selected else None
            values = [store.get_item(i).data for i in range(store.get_n_items())]
            self.update_store(collection, values)
            if previous not in ("list", "empty"):
                collection[5].set_visible_child_name(previous)
            if selected_name is not None:
                for i, value in enumerate(values):
                    if value.get("name") == selected_name:
                        collection[1].set_selected(i)
                        break

    def queue_search(self, *_):
        self.state.search_gen += 1
        if self.state.search_timer:
            self.GLib.source_remove(self.state.search_timer)
            self.state.search_timer = 0
        if self.state.alive:
            if self.search.get_text().strip():
                self.state.search_timer = self.GLib.timeout_add(80, self.read_search)
            else:
                self.read_search()
        return False

    def read_search(self):
        self.state.search_timer = 0
        query = self.search.get_text().strip()
        if not query:
            self.available[0].remove_all()
            self.available[5].set_visible_child_name("prompt")
            return False
        generation = self.state.search_gen
        self.available[5].set_visible_child_name("loading")
        self.request(_SEARCH, {"query": query, "scope": self.state.scope, "limit": 80}, partial(self.finish_search, generation))
        return False

    def finish_search(self, generation, result, error):
        if generation != self.state.search_gen:
            return
        if error or not _receipt_ok(result or {}):
            self.available[6].set_description("Could not load the package list.")
            self.available[5].set_visible_child_name("error")
            return
        if result.get("interrupted_dpkg") is True:
            self.state.interrupted = True
            self.status_banner()
        self.update_store(self.available, result.get("items") or [])

    def read_installed(self):
        if not self.state.alive:
            return
        self.state.list_gen += 1
        generation, tier = self.state.list_gen, self.state.tier
        self.installed[5].set_visible_child_name("loading")
        self.bulk.set_visible(False)
        self.request(_LIST, {"tier": tier, "limit": 500}, partial(self.finish_installed, generation, tier))

    def finish_installed(self, generation, tier, result, error):
        if generation != self.state.list_gen:
            return
        if error or not _receipt_ok(result or {}):
            self.installed[6].set_description("Could not load installed packages.")
            self.installed[5].set_visible_child_name("error")
            return
        counts = result.get("counts") or {}
        self.state.counts = counts
        self.state.truncated = result.get("truncated") is True
        for key, label in (("user", "Installed by You"), ("orphans", "Orphans"),
                           ("configs", "Configs"), ("core", "Core")):
            self.rename_tier(key, f"{label} ({counts.get(key, 0)})")
        if result.get("interrupted_dpkg") is True:
            self.state.interrupted = True
            self.status_banner()
        items = result.get("items") or []
        if tier == "user":
            items = [item for item in items if isinstance(item, dict) and item.get("protected") is not True]
        self.update_store(self.installed, items)
        show = tier in ("orphans", "configs") and bool(counts.get(tier))
        self.bulk.set_visible(show)
        self.bulk.set_label(f"Clean Up ({_size(counts.get('orphans_reclaim_kb'))})" if tier == "orphans" else "Purge All")
        self.bulk.set_sensitive(not self.state.busy and not self.state.mutating and not self.state.tx.get("active") and
                           (tier != "configs" or not self.state.truncated))
        if tier == "configs" and self.state.truncated:
            self.bulk.set_tooltip_text("Too many configuration packages to purge in one request.")

    def launch_app(self, data):
        app = self.Gio.DesktopAppInfo.new(data.get("desktop_id") or "")
        if app:
            try:
                if app.launch([], None):
                    return
            except self.GLib.Error:
                pass
        # The current face/app door toggles an executable rather than launching
        # a desktop ID, so it cannot safely substitute for Gio here.
        self.root.add_toast(self.Adw.Toast(title="This application could not be launched."))
