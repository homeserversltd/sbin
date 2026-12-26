"""Debian packages, projected from the Caduceus packages doors."""
from __future__ import annotations

import os

from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common import _background, _receipt_ok, _refusal_signal, _settings_request
from .notifications import _profile

PLUG = None if _profile() == "homeserver" else {
    "id": "packages", "title": "Packages", "icon": "system-software-install-symbolic",
    "order": 15, "parent": None,
}

_BASE = "/api/v1/settings/packages/"
_SEARCH = _BASE + "search-available-debian-packages-by-query"
_LIST = _BASE + "list-installed-debian-packages-by-tier"
_DETAILS = _BASE + "read-one-debian-package-details-by-name"
_SIMULATE = _BASE + "simulate-one-debian-package-transaction-plan"
_APPLY = _BASE + "apply-one-debian-package-transaction-detached"
_STATUS = _BASE + "read-active-debian-package-transaction-status"
_REFRESH = _BASE + "refresh-debian-package-catalog-index"
_PKG_ITEM = None


def _size(kb):
    try:
        kb = float(kb or 0)
    except (TypeError, ValueError):
        return ""
    return f"{kb / 1024:.1f} MB" if abs(kb) >= 1024 else f"{kb:.0f} KB"


def _reason(receipt, fallback):
    signal = _refusal_signal(receipt) if isinstance(receipt, dict) else ""
    return {
        "protected-os-spine-refused": "This change would remove or downgrade protected system software.",
        "harmonia-conflict-wall-refused": "This change would delete settings managed by the system.",
        "apt-simulation-broken": "This change would leave some packages without software they need.",
        "package-transaction-busy": "Another package task is already running.",
    }.get(signal, fallback)


def _task_status(receipt):
    return {"running": "Task in progress…", "succeeded": "Task completed.",
            "failed": "The package task failed.", "idle": "No package task is running."}.get(
        receipt.get("state"), "Task status is unavailable.")


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango

    global _PKG_ITEM
    if _PKG_ITEM is None:
        class PkgItem(GObject.Object):
            def __init__(self, data):
                super().__init__()
                self.data = data
        _PKG_ITEM = PkgItem

    root = Adw.ToastOverlay()
    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=True, vexpand=True)
    root.set_child(body)
    banner = Adw.Banner(revealed=False)
    body.append(banner)
    state = {"alive": False, "epoch": 0, "search_gen": 0, "list_gen": 0,
             "search_timer": 0, "poll_timer": 0, "polling": False, "busy": False,
             "scope": "all", "tier": "user", "counts": {}, "truncated": False,
             "tx": {}, "last_tx": None, "error": "", "interrupted": False,
             "dialogs": set(), "window": None, "keys": None,
             "view_mode": "split", "saved_pos": None,
             "mutating": 0, "confirming": False, "deferred_error": ""}
    tasks = Gtk.Button(visible=False, valign=Gtk.Align.CENTER)
    view_btn = Gtk.Button.new_from_icon_name("view-dual-symbolic")
    view_btn.set_focus_on_click(False)
    refresh = Gtk.Button.new_from_icon_name("view-refresh-symbolic")
    refresh.set_tooltip_text("Refresh package catalog")
    root.header_buttons = (tasks, view_btn, refresh)

    def request(path, payload, finish, attended=False):
        epoch = state["epoch"]
        mutation = attended and path in (_APPLY, _REFRESH)
        if mutation:
            state["mutating"] += 1
        def work():
            stale = GATE.attendance
            result = _settings_request(path, payload)
            if attended and not _receipt_ok(result) and _refusal_signal(result) in ATTENDANCE_REFUSALS:
                if GATE.reopen_inline(root, stale_attendance=stale):
                    result = _settings_request(path, payload)
            return result
        def done(result, error):
            if mutation:
                state["mutating"] -= 1
            if state["alive"] and state["epoch"] == epoch:
                finish(result, error)
            elif mutation:
                if error or not _receipt_ok(result or {}) or result.get("status") != "started":
                    state["deferred_error"] = _reason(result, "The package task did not start.")
                if state["alive"]:
                    if state["deferred_error"]:
                        set_error(state.pop("deferred_error"))
                        state["deferred_error"] = ""
                    poll_status()
            return False
        _background(GLib, work, done)

    def dialog(title):
        sheet = Adw.Dialog(title=title, content_width=560, content_height=600)
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        scroll = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        clamp = Adw.Clamp(maximum_size=520)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(box, "set_margin_" + edge)(12)
        clamp.set_child(box)
        scroll.set_child(clamp)
        toolbar.set_content(scroll)
        sheet.set_child(toolbar)
        state["dialogs"].add(sheet)
        sheet.connect("closed", lambda d: state["dialogs"].discard(d))
        return sheet, box

    def text_label(text, *classes, selectable=False):
        label = Gtk.Label(label=str(text or ""), xalign=0, wrap=True, selectable=selectable)
        for name in classes:
            label.add_css_class(name)
        return label

    def status_banner():
        if state["interrupted"]:
            banner.set_title("Package management was interrupted and needs repair.")
            banner.set_button_label("Repair")
            banner.set_revealed(True)
        elif state["error"]:
            banner.set_title("A package operation could not be completed.")
            banner.set_button_label("Details")
            banner.set_revealed(True)
        else:
            banner.set_revealed(False)

    def log_dialog(*_):
        sheet, box = dialog("Package task details")
        label = text_label(state["error"] or "Reading task status…", selectable=True)
        log = text_label("", "monospace", selectable=True)
        box.append(label)
        box.append(log)
        def update(result, error):
            if sheet not in state["dialogs"]:
                return
            if error or not _receipt_ok(result or {}):
                label.set_text(state["error"] or "Task status is unavailable.")
            else:
                label.set_text(state["error"] or _task_status(result))
                log.set_text("\n".join(str(line) for line in result.get("log_tail", [])))
        request(_STATUS, {"include_log": True, "log_lines": 200}, update)
        sheet.present(root)
        state["task_sheet"] = (sheet, label, log)

    def set_error(message, receipt=None):
        hits = receipt.get("protected_hits", []) if isinstance(receipt, dict) else []
        lines = [str(message)]
        for hit in hits:
            if isinstance(hit, dict):
                lines.append(f"{hit.get('name', '')}: {hit.get('reason') or 'Protected.'}")
        state["error"] = "\n".join(lines)
        status_banner()

    def banner_clicked(*_):
        if state["interrupted"]:
            simulate("repair", [])
        else:
            log_dialog()
    banner.connect("button-clicked", banner_clicked)
    tasks.connect("clicked", log_dialog)

    searchbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    searchbar.set_margin_start(12)
    searchbar.set_margin_end(12)
    searchbar.set_margin_top(8)
    searchbar.set_margin_bottom(8)
    search = Gtk.SearchEntry(placeholder_text="Search Debian packages, apps, or CLI tools…", hexpand=True)
    searchbar.append(search)

    def toggles(entries, changed):
        if hasattr(Adw, "ToggleGroup"):
            group = Adw.ToggleGroup()
            for key, label in entries:
                group.add(Adw.Toggle(name=key, label=label))
            group.set_active_name(entries[0][0])
            group.connect("notify::active-name", lambda g, _p: changed(g.get_active_name()))
            def rename(key, label):
                group.get_toggle_by_name(key).set_label(label)
            return group, rename
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        box.add_css_class("linked")
        buttons = {}
        first = None
        for key, label in entries:
            button = Gtk.ToggleButton(label=label)
            if first is None:
                first = button
            else:
                button.set_group(first)
            buttons[key] = button
            box.append(button)
            button.connect("toggled", lambda b, k=key: changed(k) if b.get_active() else None)
        first.set_active(True)
        return box, lambda key, label: buttons[key].set_label(label)

    def scope_changed(value):
        if value:
            state["scope"] = value
            if state["alive"]:
                queue_search()
    scopes, _ = toggles([("all", "All"), ("apps", "Apps"), ("cli", "CLI")], scope_changed)
    searchbar.append(scopes)
    body.append(searchbar)
    paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, hexpand=True, vexpand=True)
    paned.set_wide_handle(False)
    paned.set_resize_start_child(True)
    paned.set_resize_end_child(True)
    paned.set_shrink_start_child(False)
    paned.set_shrink_end_child(False)
    body.append(paned)

    def make_list():
        store = Gio.ListStore.new(_PKG_ITEM)
        selection = Gtk.SingleSelection.new(store)
        selection.set_autoselect(False)
        selection.set_can_unselect(True)
        factory = Gtk.SignalListItemFactory()
        view = Gtk.ListView.new(selection, factory)
        view.add_css_class("rich-list")
        view.set_single_click_activate(True)
        scroll = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_child(view)
        stack = Gtk.Stack(hexpand=True, vexpand=True)
        stack.add_named(scroll, "list")
        stack.add_named(Adw.StatusPage(title="Loading…"), "loading")
        stack.add_named(Adw.StatusPage(title="No packages found"), "empty")
        err = Adw.StatusPage(title="Packages could not be read")
        stack.add_named(err, "error")
        # Let the shell find the page's own scroller before it is mapped.
        stack.set_visible_child_name("list")
        return store, selection, factory, view, scroll, stack, err

    available = make_list()
    installed = make_list()
    available[5].add_named(Adw.StatusPage(
        title="Search Debian packages",
        description="Type a package, app, or tool name above to search."), "prompt")
    paned.set_start_child(available[5])
    bottom = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, vexpand=True)
    tierbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    tierbar.set_margin_start(12)
    tierbar.set_margin_end(12)
    tierbar.set_margin_top(8)
    tierbar.set_margin_bottom(8)
    def tier_changed(value):
        if value:
            state["tier"] = value
            if state["alive"]:
                read_installed()
    tiers, rename_tier = toggles([("user", "Installed by You (0)"), ("orphans", "Orphans (0)"),
                                  ("configs", "Configs (0)"), ("core", "Core (0)")], tier_changed)
    tierbar.append(tiers)
    bulk = Gtk.Button(visible=False, halign=Gtk.Align.END, hexpand=True)
    tierbar.append(bulk)
    bottom.append(tierbar)
    bottom.append(installed[5])
    paned.set_end_child(bottom)

    def icon(image, data):
        path, name = data.get("icon_path"), data.get("icon_name")
        if isinstance(path, str) and os.path.isfile(path):
            image.set_from_gicon(Gio.FileIcon.new(Gio.File.new_for_path(path)))
        elif isinstance(name, str) and Gtk.IconTheme.get_for_display(image.get_display()).has_icon(name):
            image.set_from_icon_name(name)
        elif data.get("is_app"):
            image.set_from_icon_name("application-x-executable-symbolic")
        elif data.get("section") in ("utils", "shells"):
            image.set_from_icon_name("utilities-terminal-symbolic")
        else:
            image.set_from_icon_name("package-x-generic-symbolic")

    def row_setup(_factory, item):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        for edge in ("top", "bottom", "start", "end"):
            getattr(row, "set_margin_" + edge)(8)
        image = Gtk.Image(pixel_size=32)
        row.append(image)
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, hexpand=True)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        title = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        title.add_css_class("heading")
        name = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        name.add_css_class("monospace")
        name.add_css_class("dim-label")
        version = Gtk.Label(xalign=0)
        version.add_css_class("caption")
        version.add_css_class("dim-label")
        size = Gtk.Label(xalign=0)
        size.add_css_class("numeric")
        size.add_css_class("dim-label")
        for widget in (title, name, version, size):
            line.append(widget)
        column.append(line)
        summary = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END, max_width_chars=40)
        summary.add_css_class("dim-label")
        column.append(summary)
        row.append(column)
        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6, valign=Gtk.Align.CENTER)
        row.append(controls)
        item.set_child(row)
        item.parts = (image, title, name, version, size, summary, controls)

    def row_bind(_factory, item, is_installed):
        data = item.get_item().data
        image, title, name, version, size, summary, controls = item.parts
        while controls.get_first_child():
            controls.remove(controls.get_first_child())
        icon(image, data)
        pkg = str(data.get("name") or "")
        display = str(data.get("display_name") or pkg)
        title.set_text(display)
        name.set_text(pkg)
        name.set_visible(is_installed or display.casefold() != pkg.casefold())
        version.set_text(str(data.get("version") or ""))
        size.set_text(_size(data.get("installed_size_kb")))
        summary.set_text(str(data.get("summary") or ""))
        tx = state["tx"]
        if tx.get("active") and (pkg == tx.get("current_package") or pkg in (tx.get("packages") or [])):
            spinner = Adw.Spinner() if hasattr(Adw, "Spinner") else Gtk.Spinner(spinning=True)
            controls.append(spinner)
            controls.append(text_label(f"{tx.get('percent') or 0:.0f}%", "caption"))
            return
        if is_installed and data.get("desktop_id"):
            launch = Gtk.Button(label="Launch")
            launch.add_css_class("flat")
            launch.connect("clicked", lambda *_: launch_app(data))
            controls.append(launch)
        if data.get("protected"):
            button = Gtk.Button(sensitive=False)
            protected = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            protected.append(Gtk.Image.new_from_icon_name("changes-prevent-symbolic"))
            protected.append(Gtk.Label(label="Protected"))
            button.set_child(protected)
            button.set_tooltip_text(str(data.get("protected_reason") or "This package protects the system."))
        elif is_installed:
            action = "purge" if state["tier"] == "configs" else "remove"
            button = Gtk.Button(label="Purge" if action == "purge" else "Remove")
            button.add_css_class("destructive-action")
            button.connect("clicked", lambda *_: simulate(action, [pkg]))
        elif data.get("installed"):
            button = Gtk.Button(label="Installed", sensitive=False)
            button.add_css_class("flat")
        else:
            button = Gtk.Button(label="Install")
            button.add_css_class("suggested-action")
            button.connect("clicked", lambda *_: simulate("install", [pkg]))
        button.set_sensitive(button.get_sensitive() and not state["busy"] and not state["mutating"] and not state["confirming"] and not tx.get("active"))
        controls.append(button)

    for collection, below in ((available, False), (installed, True)):
        collection[2].connect("setup", row_setup)
        collection[2].connect("bind", row_bind, below)
        def activated(_view, pos, c=collection, is_installed=below):
            item = c[0].get_item(pos)
            if item:
                data = dict(item.data)
                if is_installed and data.get("tier") != "configs":
                    data["installed"] = True
                details(data)
        collection[3].connect("activate", activated)

    def update_store(collection, items):
        store = collection[0]
        store.splice(0, store.get_n_items(), [_PKG_ITEM(x) for x in items if isinstance(x, dict)])
        collection[5].set_visible_child_name("list" if store.get_n_items() else "empty")

    def rerender():
        for collection in (available, installed):
            store = collection[0]
            previous = collection[5].get_visible_child_name()
            selected = collection[1].get_selected_item()
            selected_name = selected.data.get("name") if selected else None
            values = [store.get_item(i).data for i in range(store.get_n_items())]
            update_store(collection, values)
            if previous not in ("list", "empty"):
                collection[5].set_visible_child_name(previous)
            if selected_name is not None:
                for i, value in enumerate(values):
                    if value.get("name") == selected_name:
                        collection[1].set_selected(i)
                        break

    def queue_search(*_):
        state["search_gen"] += 1
        if state["search_timer"]:
            GLib.source_remove(state["search_timer"])
            state["search_timer"] = 0
        if state["alive"]:
            if search.get_text().strip():
                state["search_timer"] = GLib.timeout_add(80, read_search)
            else:
                read_search()
        return False

    def read_search():
        state["search_timer"] = 0
        query = search.get_text().strip()
        if not query:
            available[0].remove_all()
            available[5].set_visible_child_name("prompt")
            return False
        generation = state["search_gen"]
        available[5].set_visible_child_name("loading")
        def done(result, error):
            if generation != state["search_gen"]:
                return
            if error or not _receipt_ok(result or {}):
                available[6].set_description("Could not load the package list.")
                available[5].set_visible_child_name("error")
                return
            if result.get("interrupted_dpkg") is True:
                state["interrupted"] = True
                status_banner()
            update_store(available, result.get("items") or [])
        request(_SEARCH, {"query": query, "scope": state["scope"], "limit": 80}, done)
        return False

    def read_installed():
        if not state["alive"]:
            return
        state["list_gen"] += 1
        generation, tier = state["list_gen"], state["tier"]
        installed[5].set_visible_child_name("loading")
        bulk.set_visible(False)
        def done(result, error):
            if generation != state["list_gen"]:
                return
            if error or not _receipt_ok(result or {}):
                installed[6].set_description("Could not load installed packages.")
                installed[5].set_visible_child_name("error")
                return
            counts = result.get("counts") or {}
            state["counts"] = counts
            state["truncated"] = result.get("truncated") is True
            for key, label in (("user", "Installed by You"), ("orphans", "Orphans"),
                               ("configs", "Configs"), ("core", "Core")):
                rename_tier(key, f"{label} ({counts.get(key, 0)})")
            if result.get("interrupted_dpkg") is True:
                state["interrupted"] = True
                status_banner()
            items = result.get("items") or []
            if tier == "user":
                items = [item for item in items if isinstance(item, dict) and item.get("protected") is not True]
            update_store(installed, items)
            show = tier in ("orphans", "configs") and bool(counts.get(tier))
            bulk.set_visible(show)
            bulk.set_label(f"Clean Up ({_size(counts.get('orphans_reclaim_kb'))})" if tier == "orphans" else "Purge All")
            bulk.set_sensitive(not state["busy"] and not state["mutating"] and not state["tx"].get("active") and
                               (tier != "configs" or not state["truncated"]))
            if tier == "configs" and state["truncated"]:
                bulk.set_tooltip_text("Too many configuration packages to purge in one request.")
        request(_LIST, {"tier": tier, "limit": 500}, done)
    search.connect("changed", queue_search)

    def launch_app(data):
        app = Gio.DesktopAppInfo.new(data.get("desktop_id") or "")
        if app:
            try:
                if app.launch([], None):
                    return
            except GLib.Error:
                pass
        # The current face/app door toggles an executable rather than launching
        # a desktop ID, so it cannot safely substitute for Gio here.
        root.add_toast(Adw.Toast(title="This application could not be launched."))

    def apply(action, packages):
        state["busy"] = True
        rerender()
        payload = {"action": action, "packages": packages, "install_recommends": True}
        def done(result, error):
            state["busy"] = False
            if error or not _receipt_ok(result or {}) or result.get("status") != "started":
                set_error(_reason(result, "The package task did not start."), result)
                rerender()
                return
            state["error"] = ""
            state["tx"] = {"active": True, "state": "running", "action": action, "packages": packages,
                           "tx_id": result.get("tx_id"), "percent": 0}
            status_banner()
            rerender()
            poll_status()
        request(_APPLY, payload, done, attended=True)

    def plan_text(plan, requested):
        lines = []
        for field, label in (("install", "Install"), ("upgrade", "Upgrade"), ("downgrade", "Downgrade"),
                             ("remove", "Remove"), ("purge", "Purge")):
            values = plan.get(field) or []
            if values:
                rendered = []
                for value in values:
                    name = str(value.get("name", value)) if isinstance(value, dict) else str(value)
                    rendered.append(name + (" (collateral)" if field in ("remove", "purge") and name not in requested else ""))
                lines.append(label + ": " + ", ".join(rendered))
        lines.append("Download: " + _size((plan.get("download_bytes") or 0) / 1024))
        lines.append("Disk change: " + _size((plan.get("disk_delta_bytes") or 0) / 1024))
        if plan.get("broken_count"):
            lines.append("Broken dependencies: " + str(plan.get("broken_details") or plan["broken_count"]))
        return "\n".join(lines)

    def simulate(action, packages, expected_plan=None):
        if state["busy"] or state["mutating"] or state["confirming"] or state["tx"].get("active"):
            return
        state["busy"] = True
        rerender()
        def done(result, error):
            state["busy"] = False
            rerender()
            if error or not _receipt_ok(result or {}):
                set_error(_reason(result, "Could not prepare the package plan; no changes were made."), result)
                return
            if result.get("blocked") is True:
                set_error(_reason(result, "This transaction would affect protected packages."), result)
                return
            plan = result.get("plan")
            if (result.get("blocked") is not False or not isinstance(plan, dict)
                    or any(not isinstance(plan.get(k), list) for k in
                           ("install", "upgrade", "downgrade", "remove", "purge"))
                    or not isinstance(plan.get("broken_count"), int)
                    or not isinstance(plan.get("download_bytes"), (int, float))
                    or not isinstance(plan.get("disk_delta_bytes"), (int, float))):
                set_error("Could not prepare the package plan; no changes were made.")
                return
            safe_leaf = (action == "install" and result.get("clean_leaf") is True and
                         not any(plan.get(k) for k in ("upgrade", "downgrade", "remove", "purge", "broken_count")))
            if expected_plan is not None and plan == expected_plan and not plan.get("broken_count"):
                apply(action, packages)
                return
            if expected_plan is None and safe_leaf:
                apply(action, packages)
                return
            heading = "Package plan changed" if expected_plan is not None else "Confirm package changes"
            alert = Adw.AlertDialog(heading=heading, body=plan_text(plan, packages))
            state["confirming"] = True
            rerender()
            state["dialogs"].add(alert)
            check = None
            if action == "remove" and len(packages) == 1:
                check = Gtk.CheckButton(label="Also delete configuration files (Purge)")
                alert.set_extra_child(check)
            alert.add_response("cancel", "Cancel")
            alert.add_response("confirm", "Confirm")
            alert.set_response_appearance("confirm", Adw.ResponseAppearance.DESTRUCTIVE)
            alert.set_response_enabled("confirm", not bool(plan.get("broken_count")))
            alert.set_close_response("cancel")
            def response(d, answer):
                state["dialogs"].discard(d)
                state["confirming"] = False
                rerender()
                if answer == "confirm" and state["alive"]:
                    if check and check.get_active():
                        simulate("purge", packages)
                    else:
                        simulate(action, packages, expected_plan=plan)
            alert.connect("response", response)
            alert.present(root)
        request(_SIMULATE, {"action": action, "packages": packages, "install_recommends": True}, done)

    def bulk_action(*_):
        if state["tier"] == "orphans":
            simulate("autoremove", [])
        elif state["tier"] == "configs" and not state["truncated"]:
            simulate("purge", [installed[0].get_item(i).data["name"] for i in range(installed[0].get_n_items())])
    bulk.connect("clicked", bulk_action)

    def refresh_catalog(*_):
        if state["busy"] or state["mutating"] or state["confirming"] or state["tx"].get("active"):
            return
        state["busy"] = True
        refresh.set_sensitive(False)
        def done(result, error):
            state["busy"] = False
            refresh.set_sensitive(True)
            if error or not _receipt_ok(result or {}) or result.get("status") != "started":
                set_error(_reason(result, "The package catalog refresh did not start."), result)
                return
            state["tx"] = {"active": True, "state": "running", "action": "refresh", "packages": [], "tx_id": result.get("tx_id")}
            poll_status()
        request(_REFRESH, {}, done, attended=True)
    refresh.connect("clicked", refresh_catalog)

    def schedule_poll():
        if state["alive"] and not state["poll_timer"]:
            state["poll_timer"] = GLib.timeout_add(1500, poll_status)

    def poll_status():
        state["poll_timer"] = 0
        if not state["alive"]:
            return False
        if state["polling"]:
            schedule_poll()
            return False
        state["polling"] = True
        def done(result, error):
            state["polling"] = False
            if error or not _receipt_ok(result or {}):
                if state["tx"].get("active"):
                    set_error("Could not read the package task status.")
                    schedule_poll()
                return
            old = state["tx"]
            state["tx"] = result
            state["interrupted"] = result.get("interrupted_dpkg") is True
            status_banner()
            active = result.get("active") is True
            tasks.set_visible(active)
            refresh.set_sensitive(not active and not state["busy"] and not state["mutating"])
            if active:
                action = result.get("action") or ""
                name = result.get("current_package") or ", ".join(result.get("packages") or [])
                prefix = {"install": "Installing", "remove": "Removing", "purge": "Purging", "refresh": "Refreshing"}.get(action, "Working")
                percent = result.get("percent")
                tasks.set_label("Refreshing…" if action == "refresh" else f"{prefix} {name} {percent:.0f}%" if isinstance(percent, (int, float)) else f"{prefix} {name}…")
                schedule_poll()
            elif result.get("state") == "failed" and result.get("tx_id") != state["last_tx"]:
                state["last_tx"] = result.get("tx_id")
                set_error(_reason(result, "The package task failed."), result)
                queue_search()
                read_installed()
            elif result.get("state") == "succeeded" and old.get("active"):
                state["last_tx"] = result.get("tx_id")
                action = result.get("action") or old.get("action")
                names = result.get("packages") or old.get("packages") or []
                verb = {"install": "Installed", "remove": "Removed", "purge": "Purged", "autoremove": "Cleaned up", "repair": "Repaired", "refresh": "Refreshed"}.get(action, "Completed")
                root.add_toast(Adw.Toast(title=f"{verb} {', '.join(names) if names else 'packages'}"))
                queue_search()
                read_installed()
            task_sheet = state.get("task_sheet")
            if task_sheet and task_sheet[0] in state["dialogs"]:
                task_sheet[1].set_text(state["error"] or _task_status(result))
                task_sheet[2].set_text("\n".join(str(x) for x in result.get("log_tail", [])))
            rerender()
        request(_STATUS, {"include_log": True, "log_lines": 200}, done)
        return False

    def details(data):
        name = data.get("name")
        if not name:
            return
        sheet, box = dialog(str(data.get("display_name") or name))
        loading = text_label("Loading package details…", "dim-label")
        box.append(loading)
        sheet.present(root)
        def done(result, error):
            if sheet not in state["dialogs"]:
                return
            box.remove(loading)
            if error or not _receipt_ok(result or {}) or not result.get("found"):
                box.append(text_label("Could not load the package details.", selectable=True))
                return
            pkg = result.get("package") or {}
            top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            image = Gtk.Image(pixel_size=32)
            icon(image, pkg)
            top.append(image)
            box.append(top)
            box.append(text_label(f"{name}  {pkg.get('version') or ''}", "monospace", "dim-label", selectable=True))
            box.append(text_label(f"{pkg.get('origin') or ''}  {pkg.get('section') or ''}  {_size(pkg.get('installed_size_kb'))}", "dim-label", selectable=True))
            box.append(text_label(pkg.get("description") or pkg.get("summary") or "", selectable=True))
            homepage = pkg.get("homepage")
            if isinstance(homepage, str) and homepage.startswith(("http://", "https://")):
                box.append(Gtk.LinkButton(uri=homepage, label=homepage, halign=Gtk.Align.START))
            group = Adw.PreferencesGroup()
            for label, value in (("Status", pkg.get("status")), ("Tier", pkg.get("tier")),
                                 ("Protected", pkg.get("protected_reason") or ("Yes" if pkg.get("protected") else "No"))):
                group.add(Adw.ActionRow(title=label, subtitle=str(value or "—")))
            box.append(group)
            for key, label in (("depends", "Depends"), ("required_by", "Required by"), ("installed_files", "Installed files")):
                if key == "installed_files" and not pkg.get("installed"):
                    continue
                values = pkg.get(key) or []
                expander = Adw.ExpanderRow(title=f"{label} ({len(values)})")
                for value in values:
                    row = Adw.ActionRow(title=str(value))
                    expander.add_row(row)
                group.add(expander)
            action = "remove" if pkg.get("installed") else "install"
            button = Gtk.Button(label="Protected" if pkg.get("protected") else action.title())
            button.set_sensitive(not pkg.get("protected"))
            if not pkg.get("protected"):
                button.add_css_class("destructive-action" if action == "remove" else "suggested-action")
                button.connect("clicked", lambda *_: (sheet.close(), simulate(action, [name])))
            footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            for edge in ("top", "bottom", "start", "end"):
                getattr(footer, "set_margin_" + edge)(12)
            footer.append(button)
            footer_clamp = Adw.Clamp(maximum_size=520)
            footer_clamp.set_child(footer)
            sheet.get_child().add_bottom_bar(footer_clamp)
            def log_done(status, _error):
                if sheet in state["dialogs"] and _receipt_ok(status or {}) and status.get("log_tail"):
                    box.append(text_label("Recent apt log", "heading"))
                    box.append(text_label("\n".join(str(x) for x in status["log_tail"]), "monospace", selectable=True))
            request(_STATUS, {"include_log": True, "log_lines": 80}, log_done)
        request(_DETAILS, {"name": name, "include_files": bool(data.get("installed") or data.get("status") == "ii")}, done)

    def inside(focus, widget):
        return focus is not None and (focus == widget or focus.is_ancestor(widget))

    views = {
        "split": ("Split", "available"),
        "available": ("Available only", "installed"),
        "installed": ("Installed only", "split"),
    }

    def update_view_tooltip():
        label, next_mode = views[state["view_mode"]]
        view_btn.set_tooltip_text(f"View: {label} (click for {views[next_mode][0]})")

    def restore_split():
        if state["view_mode"] != "split":
            return
        if state["saved_pos"]:
            paned.set_position(state["saved_pos"])
        elif state["alive"] and paned.get_height() > 1:
            paned.set_position(int(paned.get_height() * .52))

    def cycle_view(_button):
        current = state["view_mode"]
        if current == "split" and paned.get_position() > 0:
            state["saved_pos"] = paned.get_position()
        mode = views[current][1]
        state["view_mode"] = mode
        focus = state["window"].get_focus() if state["window"] else None
        in_top = inside(focus, searchbar) or inside(focus, available[5])
        in_bottom = inside(focus, bottom)
        searchbar.set_visible(mode != "installed")
        available[5].set_visible(mode != "installed")
        bottom.set_visible(mode != "available")
        if mode == "available" and in_bottom:
            search.grab_focus()
        elif mode == "installed" and in_top:
            tiers.grab_focus()
        elif mode == "split":
            restore_split()
        update_view_tooltip()

    update_view_tooltip()
    view_btn.connect("clicked", cycle_view)

    def key_pressed(_controller, key, _code, mods):
        window = state["window"]
        focus = window.get_focus() if window else None
        in_search = inside(focus, search)
        if in_search and key in (Gdk.KEY_Down, Gdk.KEY_KP_Down):
            if available[0].get_n_items():
                available[3].grab_focus()
                available[3].scroll_to(0, Gtk.ListScrollFlags.FOCUS | Gtk.ListScrollFlags.SELECT, None)
            return True
        if in_search and key == Gdk.KEY_Escape and search.get_text():
            search.set_text("")
            return True
        if key in (Gdk.KEY_p, Gdk.KEY_P) and mods & Gdk.ModifierType.ALT_MASK:
            collection = installed if inside(focus, installed[3]) else available if inside(focus, available[3]) else None
            item = collection[1].get_selected_item() if collection else None
            if item:
                details(item.data)
                return True
        if key in (Gdk.KEY_Return, Gdk.KEY_KP_Enter) and inside(focus, available[3]):
            item = available[1].get_selected_item()
            if item and not item.data.get("installed"):
                simulate("install", [item.data.get("name")])
                return True
        home = (Gdk.KEY_Home, Gdk.KEY_KP_Home)
        end = (Gdk.KEY_End, Gdk.KEY_KP_End)
        up = (Gdk.KEY_Page_Up, Gdk.KEY_KP_Page_Up)
        down = (Gdk.KEY_Page_Down, Gdk.KEY_KP_Page_Down)
        if in_search and key in home + end:
            # Consume here and preserve the native text cursor; the shell's
            # older window capture would otherwise scroll the first pane.
            search.set_position(0 if key in home else -1)
            return True
        mode = state["view_mode"]
        single_header = mode != "split" and focus in root.header_buttons
        if key in home + end + up + down and (inside(focus, body) or single_header):
            use_installed = mode == "installed" or (mode == "split" and inside(focus, bottom))
            scroll = installed[4] if use_installed else available[4]
            adjustment = scroll.get_vadjustment()
            lower = adjustment.get_lower()
            maximum = max(lower, adjustment.get_upper() - adjustment.get_page_size())
            value = lower if key in home else maximum if key in end else adjustment.get_value() + (-1 if key in up else 1) * adjustment.get_page_increment()
            adjustment.set_value(max(lower, min(maximum, value)))
            return True
        return False

    def mapped(*_):
        state["alive"] = True
        state["epoch"] += 1
        if state["deferred_error"]:
            set_error(state["deferred_error"])
            state["deferred_error"] = ""
        window = root.get_root()
        if isinstance(window, Gtk.Window):
            keys = Gtk.EventControllerKey.new()
            keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
            keys.connect("key-pressed", key_pressed)
            window.add_controller(keys)
            state["keys"], state["window"] = keys, window
        if not paned.get_property("position-set"):
            GLib.idle_add(restore_split)
        queue_search()
        read_installed()
        poll_status()

    def unmapped(*_):
        state["alive"] = False
        state["epoch"] += 1
        state["polling"] = False
        state["busy"] = False
        state["confirming"] = False
        for name in ("search_timer", "poll_timer"):
            if state[name]:
                GLib.source_remove(state[name])
                state[name] = 0
        if state["window"] and state["keys"]:
            state["window"].remove_controller(state["keys"])
        state["window"] = state["keys"] = None
        for sheet in tuple(state["dialogs"]):
            sheet.close()
        state["dialogs"].clear()
    root.connect("map", mapped)
    root.connect("unmap", unmapped)
    return root
