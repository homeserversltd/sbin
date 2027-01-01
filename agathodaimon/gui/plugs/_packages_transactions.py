"""Package requests, plans, confirmation, polling and details."""
from __future__ import annotations

from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common import _background, _receipt_ok, _refusal_signal, _settings_request
from functools import partial
from ._packages_lists import TIER_LABELS
from ._packages_support import (
    _APPLY,
    _DETAILS,
    _REFRESH,
    _SIMULATE,
    _STATUS,
    _reason,
    _size,
    _task_status,
)


class PackageTransactions:
    def request(self, path, payload, finish, attended=False):
        epoch = self.state.epoch
        mutation = attended and path in (_APPLY, _REFRESH)
        if mutation:
            self.state.mutating += 1
        _background(self.GLib, partial(self.send_request, attended, path, payload), partial(self.finish_request, epoch, finish, mutation))

    def send_request(self, attended, path, payload):
        stale = GATE.attendance
        result = _settings_request(path, payload)
        if attended and not _receipt_ok(result) and _refusal_signal(result) in ATTENDANCE_REFUSALS:
            if GATE.reopen_inline(self.root, stale_attendance=stale):
                result = _settings_request(path, payload)
        return result

    def finish_request(self, epoch, finish, mutation, result, error):
        if mutation:
            self.state.mutating -= 1
        if self.state.alive and self.state.epoch == epoch:
            finish(result, error)
        elif mutation:
            if error or not _receipt_ok(result or {}) or result.get("status") != "started":
                self.state.deferred_error = _reason(result, "The package task did not start.")
            if self.state.alive:
                if self.state.deferred_error:
                    self.set_error(self.state.deferred_error)
                    self.state.deferred_error = ""
                self.poll_status()
        return False

    def dialog(self, title):
        sheet = self.Adw.Dialog(title=title, content_width=560, content_height=600)
        toolbar = self.Adw.ToolbarView()
        toolbar.add_top_bar(self.Adw.HeaderBar())
        scroll = self.Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        clamp = self.Adw.Clamp(maximum_size=520)
        box = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(box, "set_margin_" + edge)(12)
        clamp.set_child(box)
        scroll.set_child(clamp)
        toolbar.set_content(scroll)
        sheet.set_child(toolbar)
        self.state.dialogs.add(sheet)
        sheet.connect("closed", lambda d: self.state.dialogs.discard(d))
        return sheet, box

    def text_label(self, text, *classes, selectable=False):
        label = self.Gtk.Label(label=str(text or ""), xalign=0, wrap=True, selectable=selectable)
        for name in classes:
            label.add_css_class(name)
        return label

    def status_banner(self):
        if self.state.interrupted:
            self.banner.set_title("A software change was interrupted. Repair it to continue.")
            self.banner.set_button_label("Repair")
            self.banner.set_revealed(True)
        elif self.state.error:
            self.banner.set_title("The software change didn't finish.")
            self.banner.set_button_label("Details")
            self.banner.set_revealed(True)
        else:
            self.banner.set_revealed(False)

    def log_dialog(self, *_):
        sheet, box = self.dialog("Activity log")
        label = self.text_label(self.state.error or "Reading task status…", selectable=True)
        log = self.text_label("", "monospace", selectable=True)
        box.append(label)
        box.append(log)
        self.request(_STATUS, {"include_log": True, "log_lines": 200}, partial(self.finish_task_log, label, log, sheet))
        sheet.present(self.root)
        self.state.task_sheet = (sheet, label, log)

    def finish_task_log(self, label, log, sheet, result, error):
        if sheet not in self.state.dialogs:
            return
        if error or not _receipt_ok(result or {}):
            label.set_text(self.state.error or "Task status is unavailable.")
        else:
            label.set_text(self.state.error or _task_status(result))
            log.set_text("\n".join(str(line) for line in result.get("log_tail", [])))

    def set_error(self, message, receipt=None):
        hits = receipt.get("protected_hits", []) if isinstance(receipt, dict) else []
        lines = [str(message)]
        for hit in hits:
            if isinstance(hit, dict):
                lines.append(f"{hit.get('name', '')}: {hit.get('reason') or 'Protected.'}")
        self.state.error = "\n".join(lines)
        self.status_banner()

    def banner_clicked(self, *_):
        if self.state.interrupted:
            self.simulate("repair", [])
        else:
            self.log_dialog()

    def apply(self, action, packages):
        self.state.busy = True
        self.rerender()
        payload = {"action": action, "packages": packages, "install_recommends": True}
        self.request(_APPLY, payload, partial(self.finish_apply, action, packages), attended=True)

    def finish_apply(self, action, packages, result, error):
        self.state.busy = False
        if error or not _receipt_ok(result or {}) or result.get("status") != "started":
            self.set_error(_reason(result, "The package task did not start."), result)
            self.rerender()
            return
        self.state.error = ""
        self.state.tx = {"active": True, "state": "running", "action": action, "packages": packages,
                       "tx_id": result.get("tx_id"), "percent": 0}
        self.status_banner()
        self.rerender()
        self.poll_status()

    def plan_text(self, plan, requested):
        lines = []
        for field, label in (("install", "Install"), ("upgrade", "Upgrade"), ("downgrade", "Downgrade"),
                             ("remove", "Remove"), ("purge", "Delete settings for")):
            values = plan.get(field) or []
            if values:
                rendered = []
                for value in values:
                    name = str(value.get("name", value)) if isinstance(value, dict) else str(value)
                    rendered.append(name + (" (also affected)" if field in ("remove", "purge") and name not in requested else ""))
                lines.append(label + ": " + ", ".join(rendered))
        lines.append("Download: " + _size((plan.get("download_bytes") or 0) / 1024))
        lines.append("Disk change: " + _size((plan.get("disk_delta_bytes") or 0) / 1024))
        if plan.get("broken_count"):
            lines.append("Broken dependencies: " + str(plan.get("broken_details") or plan["broken_count"]))
        return "\n".join(lines)

    def simulate(self, action, packages, expected_plan=None):
        if self.state.busy or self.state.mutating or self.state.confirming or self.state.tx.get("active"):
            return
        self.state.busy = True
        self.rerender()
        self.request(_SIMULATE, {"action": action, "packages": packages, "install_recommends": True}, partial(self.finish_simulation, action, expected_plan, packages))

    def finish_simulation(self, action, expected_plan, packages, result, error):
        self.state.busy = False
        self.rerender()
        if error or not _receipt_ok(result or {}):
            self.set_error(_reason(result, "Could not prepare the package plan; no changes were made."), result)
            return
        if result.get("blocked") is True:
            self.set_error(_reason(result, "This transaction would affect protected packages."), result)
            return
        plan = result.get("plan")
        if (result.get("blocked") is not False or not isinstance(plan, dict)
                or any(not isinstance(plan.get(k), list) for k in
                       ("install", "upgrade", "downgrade", "remove", "purge"))
                or not isinstance(plan.get("broken_count"), int)
                or not isinstance(plan.get("download_bytes"), (int, float))
                or not isinstance(plan.get("disk_delta_bytes"), (int, float))):
            self.set_error("Could not prepare the package plan; no changes were made.")
            return
        safe_leaf = (action == "install" and result.get("clean_leaf") is True and
                     not any(plan.get(k) for k in ("upgrade", "downgrade", "remove", "purge", "broken_count")))
        if expected_plan is not None and plan == expected_plan and not plan.get("broken_count"):
            self.apply(action, packages)
            return
        if expected_plan is None and safe_leaf:
            self.apply(action, packages)
            return
        heading = "Package plan changed" if expected_plan is not None else "Confirm package changes"
        alert = self.Adw.AlertDialog(heading=heading, body=self.plan_text(plan, packages))
        self.state.confirming = True
        self.rerender()
        self.state.dialogs.add(alert)
        check = None
        if action == "remove" and len(packages) == 1:
            check = self.Gtk.CheckButton(label="Also delete saved settings")
            alert.set_extra_child(check)
        alert.add_response("cancel", "Cancel")
        alert.add_response("confirm", "Confirm")
        alert.set_response_appearance("confirm", self.Adw.ResponseAppearance.DESTRUCTIVE)
        alert.set_response_enabled("confirm", not bool(plan.get("broken_count")))
        alert.set_default_response("confirm")
        alert.set_close_response("cancel")
        alert.connect("response", partial(self.confirm_transaction, action, check, packages, plan))
        alert.present(self.root)

    def confirm_transaction(self, action, check, packages, plan, d, answer):
        self.state.dialogs.discard(d)
        self.state.confirming = False
        self.rerender()
        if answer == "confirm" and self.state.alive:
            if check and check.get_active():
                self.simulate("purge", packages)
            else:
                self.simulate(action, packages, expected_plan=plan)

    def refresh_catalog(self, *_):
        if self.state.busy or self.state.mutating or self.state.confirming or self.state.tx.get("active"):
            return
        self.state.busy = True
        self.refresh.set_sensitive(False)
        self.request(_REFRESH, {}, self.finish_catalog_refresh, attended=True)

    def finish_catalog_refresh(self, result, error):
        self.state.busy = False
        self.refresh.set_sensitive(True)
        if error or not _receipt_ok(result or {}) or result.get("status") != "started":
            self.set_error(_reason(result, "The package catalog refresh did not start."), result)
            return
        self.state.tx = {"active": True, "state": "running", "action": "refresh", "packages": [], "tx_id": result.get("tx_id")}
        self.poll_status()

    def schedule_poll(self):
        if self.state.alive and not self.state.poll_timer:
            self.state.poll_timer = self.GLib.timeout_add(1500, self.poll_status)

    def poll_status(self):
        self.state.poll_timer = 0
        if not self.state.alive:
            return False
        if self.state.polling:
            self.schedule_poll()
            return False
        self.state.polling = True
        self.request(_STATUS, {"include_log": True, "log_lines": 200}, self.finish_task_poll)
        return False

    def finish_task_poll(self, result, error):
        self.state.polling = False
        if error or not _receipt_ok(result or {}):
            if self.state.tx.get("active"):
                self.set_error("Could not read the package task status.")
                self.schedule_poll()
            return
        old = self.state.tx
        self.state.tx = result
        self.state.interrupted = result.get("interrupted_dpkg") is True
        self.status_banner()
        active = result.get("active") is True
        self.tasks.set_visible(active)
        self.refresh.set_sensitive(not active and not self.state.busy and not self.state.mutating)
        if active:
            action = result.get("action") or ""
            name = result.get("current_package") or ", ".join(result.get("packages") or [])
            prefix = {"install": "Installing", "remove": "Removing", "purge": "Deleting settings for", "refresh": "Refreshing"}.get(action, "Working")
            percent = result.get("percent")
            self.tasks.set_label("Refreshing…" if action == "refresh" else f"{prefix} {name} {percent:.0f}%" if isinstance(percent, (int, float)) else f"{prefix} {name}…")
            self.schedule_poll()
        elif result.get("state") == "failed" and result.get("tx_id") != self.state.last_tx:
            self.state.last_tx = result.get("tx_id")
            self.set_error(_reason(result, "The package task failed."), result)
            self.queue_search()
            self.read_installed()
        elif result.get("state") == "succeeded" and old.get("active"):
            self.state.last_tx = result.get("tx_id")
            action = result.get("action") or old.get("action")
            names = result.get("packages") or old.get("packages") or []
            verb = {"install": "Installed", "remove": "Removed", "purge": "Deleted settings for", "autoremove": "Cleaned up", "repair": "Repaired", "refresh": "Refreshed"}.get(action, "Completed")
            self.root.add_toast(self.Adw.Toast(title=f"{verb} {', '.join(names) if names else 'packages'}"))
            self.queue_search()
            self.read_installed()
        task_sheet = self.state.task_sheet
        if task_sheet and task_sheet[0] in self.state.dialogs:
            task_sheet[1].set_text(self.state.error or _task_status(result))
            task_sheet[2].set_text("\n".join(str(x) for x in result.get("log_tail", [])))
        self.rerender()

    def details(self, data):
        name = data.get("name")
        if not name:
            return
        sheet, box = self.dialog(str(data.get("display_name") or name))
        loading = self.text_label("Loading package details…", "dim-label")
        box.append(loading)
        sheet.present(self.root)
        self.request(_DETAILS, {"name": name, "include_files": bool(data.get("installed") or data.get("status") == "ii")}, partial(self.finish_details, box, loading, name, sheet))

    def finish_details(self, box, loading, name, sheet, result, error):
        if sheet not in self.state.dialogs:
            return
        box.remove(loading)
        if error or not _receipt_ok(result or {}) or not result.get("found"):
            box.append(self.text_label("Could not load the package details.", selectable=True))
            return
        pkg = result.get("package") or {}
        top = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=12)
        image = self.Gtk.Image(pixel_size=32)
        self.icon(image, pkg)
        top.append(image)
        box.append(top)
        box.append(self.text_label(f"{name}  {pkg.get('version') or ''}", "monospace", "dim-label", selectable=True))
        box.append(self.text_label(f"{pkg.get('origin') or ''}  {pkg.get('section') or ''}  {_size(pkg.get('installed_size_kb'))}", "dim-label", selectable=True))
        box.append(self.text_label(pkg.get("description") or pkg.get("summary") or "", selectable=True))
        homepage = pkg.get("homepage")
        if isinstance(homepage, str) and homepage.startswith(("http://", "https://")):
            box.append(self.Gtk.LinkButton(uri=homepage, label=homepage, halign=self.Gtk.Align.START))
        group = self.Adw.PreferencesGroup()
        for label, value in (("Status", pkg.get("status")), ("Category", TIER_LABELS.get(str(pkg.get("tier")))),
                             ("Protected", pkg.get("protected_reason") or ("Yes" if pkg.get("protected") else "No"))):
            group.add(self.Adw.ActionRow(title=label, subtitle=str(value or "—")))
        box.append(group)
        for key, label in (("depends", "Depends"), ("required_by", "Required by"), ("installed_files", "Installed files")):
            if key == "installed_files" and not pkg.get("installed"):
                continue
            values = pkg.get(key) or []
            expander = self.Adw.ExpanderRow(title=f"{label} ({len(values)})")
            for value in values:
                row = self.Adw.ActionRow(title=str(value))
                expander.add_row(row)
            group.add(expander)
        action = "remove" if pkg.get("installed") else "install"
        button = self.Gtk.Button(label="Protected" if pkg.get("protected") else action.title())
        button.set_sensitive(not pkg.get("protected"))
        if not pkg.get("protected"):
            button.add_css_class("destructive-action" if action == "remove" else "suggested-action")
            button.connect("clicked", lambda *_: (sheet.close(), self.simulate(action, [name])))
        footer = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL)
        for edge in ("top", "bottom", "start", "end"):
            getattr(footer, "set_margin_" + edge)(12)
        footer.append(button)
        footer_clamp = self.Adw.Clamp(maximum_size=520)
        footer_clamp.set_child(footer)
        sheet.get_child().add_bottom_bar(footer_clamp)
        self.request(_STATUS, {"include_log": True, "log_lines": 80}, partial(self.finish_details_log, box, sheet))

    def finish_details_log(self, box, sheet, status, _error):
        if sheet in self.state.dialogs and _receipt_ok(status or {}) and status.get("log_tail"):
            box.append(self.text_label("Activity log", "heading"))
            box.append(self.text_label("\n".join(str(x) for x in status["log_tail"]), "monospace", selectable=True))
