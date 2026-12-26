"""Update-module rendering, Safe mode and module mutations."""
from __future__ import annotations

import threading
from typing import Any
from ._common import _background, _receipt_ok
from functools import partial
from ._harmonia_updates_doors import (
    MODULES_DOOR,
    _is_core_module,
    _read_safe_modules,
    _set_safe_mode,
    _toggle_module,
)
from ._harmonia_updates_format import _humanize, _receipt_error, _text


class UpdatesModules:
    def render_safe_modes(self) -> None:
        safe_modules = self.state.safe_modules
        enabled = "harmonia" in safe_modules if safe_modules is not None else None
        pending = self.state.safe_mode_pending is not None
        self.safe_mode_switch.set_visible(enabled is not None)
        for switch, handler in ((self.safe_mode_switch, self.safe_mode_handler), (self.modules_safe_switch, self.modules_safe_handler)):
            with switch.handler_block(handler):
                switch.set_active(enabled is True)
                switch.set_state(enabled is True)
            switch.set_sensitive(enabled is not None and not pending)

        read_error = enabled is None and bool(self.state.safe_mode_read_error)
        if enabled is None:
            summary = "Could not read Safe mode settings." if read_error else "Reading Safe mode settings…"
        elif enabled:
            summary = "On — holds core appliance updates to verified releases with automatic rollback."
        else:
            summary = "Off — new releases install right away, with no automatic rollback."
        if enabled:
            self.breaker.add_css_class("accent")
        else:
            self.breaker.remove_css_class("accent")
        feedback = ("Saving Safe mode setting…", False) if pending else self.state.safe_mode_feedback
        message, error = feedback if feedback is not None else (summary, read_error)
        self.safe_mode_row.set_subtitle(self.GLib.markup_escape_text(message))
        for label, text, failed in (
            (self.modules_safe_summary, summary, read_error),
            (self.modules_safe_feedback, message if feedback is not None else "", error),
        ):
            label.set_text(text)
            label.remove_css_class("dim-label" if failed else "error")
            label.add_css_class("error" if failed else "dim-label")
        self.modules_safe_feedback.set_visible(feedback is not None)

    def module_locked_by_safe_mode(self, item: dict[str, Any]) -> bool:
        safe_modules = self.state.safe_modules or set()
        return (item["enabled"] is True and "harmonia" in safe_modules
                and _is_core_module(item, safe_modules))

    def render_module_setting(self, item: dict[str, Any]) -> None:
        identifier = item["id"]
        switch, handler, setting_label, error_label = self.module_controls[identifier]
        pending = self.state.module_pending.get(identifier)
        known = type(item["enabled"]) is bool
        locked = self.module_locked_by_safe_mode(item)
        enabled = pending["requested"] if pending is not None else item["enabled"] is True
        with switch.handler_block(handler):
            switch.set_active(enabled)
            switch.set_state(enabled)
        # Keep keyboard focus while saving an unlocked setting; toggle_module holds repeats.
        switch.set_sensitive(known and not locked)
        switch.update_state([self.Gtk.AccessibleState.BUSY], [pending is not None])
        if pending is not None:
            message = "Saving…"
        elif not known:
            message = "Module setting unavailable."
        elif locked:
            message = "Locked by Safe mode."
        else:
            message = ""
        failed = not known and pending is None
        setting_label.set_text(message)
        setting_label.set_visible(bool(message))
        setting_label.remove_css_class("dim-label" if failed else "error")
        setting_label.add_css_class("error" if failed else "dim-label")
        error_message = self.state.module_errors.get(identifier, "")
        error_label.set_text(error_message)
        error_label.set_visible(bool(error_message))

    def render_modules(self) -> None:
        ready = self.state.modules_ready
        items = self.state.modules if ready else []
        error = self.state.modules_error or ("" if ready else "Update modules unavailable.")
        self.modules_button.set_subtitle(self.GLib.markup_escape_text(f"{sum(item['enabled'] is True for item in items)} enabled" if ready else error))
        self.module_error_label.set_text(error)
        self.module_error_label.set_visible(bool(error))
        self.module_empty_label.set_visible(ready and not items)

        layout = [(item["id"], _text(item["title"]), _text(item["summary"]),
                   _text(item.get("repo")) or item["id"], _is_core_module(item, self.state.safe_modules))
                  for item in items]
        # A switch's pending or confirmed value must not replace its focused card.
        if layout != self.module_layout:
            self.module_layout = layout
            focused_module = next(
                (identifier for identifier, control in self.module_controls.items() if control[0].has_focus()), None,
            )
            self.module_controls.clear()
            self.clear(self.core_module_flow)
            self.clear(self.other_module_flow)
            for identifier, title, summary, repo_tag, core in layout:
                card = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, hexpand=True, vexpand=False)
                card.add_css_class("card")
                content = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=6, vexpand=True)
                for edge in ("top", "bottom", "start", "end"):
                    getattr(content, f"set_margin_{edge}")(10)
                card.append(content)

                title = title or _humanize(identifier)
                header = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
                title_label = self.Gtk.Label(label=title, xalign=0, wrap=True, hexpand=True, width_chars=10, max_width_chars=22)
                title_label.add_css_class("heading")
                header.append(title_label)
                repo_label = self.Gtk.Label(label=repo_tag, xalign=1, valign=self.Gtk.Align.START)
                for css_class in ("monospace", "dim-label", "update-module-repo-pill"):
                    repo_label.add_css_class(css_class)
                header.append(repo_label)
                content.append(header)
                if summary:
                    summary_label = self.Gtk.Label(label=summary, xalign=0, wrap=True, width_chars=16, max_width_chars=30)
                    summary_label.add_css_class("dim-label")
                    content.append(summary_label)

                setting_label = self.Gtk.Label(xalign=0, wrap=True, visible=False, max_width_chars=30)
                content.append(setting_label)
                control_row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
                control_row.set_vexpand(True)
                control_row.set_valign(self.Gtk.Align.END)
                control_row.append(self.Gtk.Label(label="Enabled", xalign=0, hexpand=True))
                module_switch = self.Gtk.Switch(valign=self.Gtk.Align.CENTER)
                module_switch.update_property([self.Gtk.AccessibleProperty.LABEL], [f"Enable {title} module"])
                control_row.append(module_switch)
                content.append(control_row)
                handler = module_switch.connect("state-set", self.toggle_module, identifier)
                error_label = self.Gtk.Label(xalign=0, wrap=True, visible=False, max_width_chars=30)
                error_label.add_css_class("error")
                content.append(error_label)
                self.module_controls[identifier] = module_switch, handler, setting_label, error_label
                flow = self.core_module_flow if core else self.other_module_flow
                flow.append(card)
            self.core_module_flow.set_visible(self.core_module_flow.get_first_child() is not None)
            self.other_modules.set_visible(self.other_module_flow.get_first_child() is not None)
            if focused_module in self.module_controls:
                target = self.module_controls[focused_module][0]

                self.GLib.idle_add(partial(self.restore_module_focus, target))
        for item in items:
            self.render_module_setting(item)

    def restore_module_focus(self, target) -> bool:
        self.restore_action_focus(target, True)
        return False

    def finish_modules(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["modules"] or not self.state.alive:
            return False
        previous = (self.state.modules_ready, self.state.modules_error, self.state.modules,
                    dict(self.state.module_pending), dict(self.state.module_errors))
        self.state.modules_ready = False
        self.state.modules_error = ""
        if error:
            self.state.modules_error = error
        elif not isinstance(receipt, dict) or not _receipt_ok(receipt) or not isinstance(receipt.get("modules"), list):
            self.state.modules_error = _receipt_error(receipt, "Update-module read refused.")
        else:
            modules: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in receipt["modules"]:
                if not isinstance(item, dict):
                    continue
                identifier = _text(item.get("id"))
                if not identifier or identifier in seen:
                    continue
                seen.add(identifier)
                enabled = item.get("enabled") if type(item.get("enabled")) is bool else None
                title = item.get("title") if isinstance(item.get("title"), str) else ""
                summary = item.get("summary") if isinstance(item.get("summary"), str) else ""
                modules.append(
                    {
                        "id": identifier,
                        "enabled": enabled,
                        "title": title,
                        "summary": summary,
                        "in_syzygy": item.get("in_syzygy") if isinstance(item.get("in_syzygy"), bool) else None,
                        "repo": item.get("repo") if isinstance(item.get("repo"), str) else None,
                    }
                )
            self.state.modules = modules
            self.state.modules_ready = True
            for identifier, pending in list(self.state.module_pending.items()):
                observed = next((item["enabled"] for item in modules if item["id"] == identifier), None)
                if pending["phase"] == "confirming" and type(observed) is bool:
                    self.state.module_pending.pop(identifier, None)
                    if observed != pending["requested"]:
                        self.state.module_errors[identifier] = "Couldn't confirm the update-module change. Refresh the list and try again."
                    else:
                        self.state.module_errors.pop(identifier, None)
        current = (self.state.modules_ready, self.state.modules_error, self.state.modules,
                   self.state.module_pending, self.state.module_errors)
        if previous != current:
            self.render_modules()
        self.sync_history_filter()
        return False

    def observe_safe_modes(self, safe_modules: set[str] | None, error: str | None) -> None:
        changed = self.state.safe_modules != safe_modules
        self.state.safe_modules = safe_modules
        self.state.safe_mode_read_error = error or ""
        if changed:
            self.render_modules()
        self.render_safe_modes()

    def request_safe_mode(self) -> None:
        if self.state.safe_mode_pending is not None:
            return
        self.reads["safe_mode"] += 1
        generation = self.reads["safe_mode"]

        _background(self.GLib, _read_safe_modules, partial(self.finish_safe_mode_read, generation))

    def finish_safe_mode_read(self, generation, safe_modules: set[str] | None, error: str | None) -> bool:
        if generation == self.reads["safe_mode"] and self.state.alive:
            self.state.safe_mode_feedback = None
            self.observe_safe_modes(safe_modules, error)
        return False

    def toggle_safe_mode(self, switch: Any, requested: bool, identifier: str) -> bool:
        safe_modules = self.state.safe_modules
        if (not self.state.alive or safe_modules is None or self.state.safe_mode_pending is not None
                or requested == (identifier in safe_modules)):
            return True
        # The two device switches share one write and readback.
        had_focus = switch.has_focus()
        self.state.safe_mode_pending = identifier
        self.state.safe_mode_feedback = None
        self.reads["safe_mode"] += 1
        generation = self.reads["safe_mode"]
        self.render_safe_modes()

        _background(self.GLib, lambda: _set_safe_mode(identifier, requested, lambda: self.prompt_pin(partial(self.safe_mode_is_current, generation))), partial(self.finish_safe_mode_toggle, generation, had_focus, identifier, requested, switch))
        return True

    def safe_mode_is_current(self, generation) -> bool:
        return generation == self.reads["safe_mode"] and self.state.alive

    def finish_safe_mode_toggle(self, generation, had_focus, identifier, requested, switch, receipt: Any, error: str | None) -> bool:
        saved = not error and isinstance(receipt, dict) and _receipt_ok(receipt)

        # Even a failed write reply can leave the setting changed. Observe; never retry the change here.
        _background(self.GLib, _read_safe_modules, partial(self.confirm_safe_mode_toggle, generation, had_focus, identifier, requested, saved, switch))
        return False

    def confirm_safe_mode_toggle(self, generation, had_focus, identifier, requested, saved, switch, observed: set[str] | None, read_error: str | None) -> bool:
        self.state.safe_mode_pending = None
        if not self.safe_mode_is_current(generation):
            if self.state.alive:
                self.request_safe_mode()
            return False
        if not saved:
            message, failed = "Could not save the Safe mode setting.", True
        elif observed is None or (identifier in observed) != requested:
            message, failed = "Could not confirm the Safe mode setting.", True
        else:
            message, failed = "Safe mode confirmed." if requested else "Developer mode confirmed.", False
        self.state.safe_mode_feedback = (message, failed)
        self.observe_safe_modes(observed, read_error)
        self.restore_action_focus(switch, had_focus)
        return False

    def toggle_module(self, switch: Any, requested: bool, identifier: str) -> bool:
        if type(requested) is not bool:
            return True
        pending = self.state.module_pending.get(identifier)
        if pending is not None:
            # GTK moves the slider before emitting state-set, even for a repeat.
            control = self.module_controls.get(identifier)
            if control is not None and control[0] is switch:
                with switch.handler_block(control[1]):
                    switch.set_active(pending["requested"])
            return True
        item = next((module for module in self.state.modules if module["id"] == identifier), None)
        if item is None or type(item["enabled"]) is not bool:
            return True
        previous = item["enabled"]
        if requested == previous:
            return True
        if not requested and self.module_locked_by_safe_mode(item):
            control = self.module_controls.get(identifier)
            if control is not None and control[0] is switch:
                self.render_module_setting(item)
            return True
        self.state.module_sequence += 1
        sequence = self.state.module_sequence
        self.state.module_pending[identifier] = {
            "sequence": sequence,
            "requested": requested,
            "phase": "saving",
        }
        self.state.module_errors.pop(identifier, None)
        self.render_modules()

        payload = {"enabled": requested}

        threading.Thread(target=partial(self.mutate_module, identifier, payload, sequence), daemon=True).start()
        return True

    def finish_module_toggle(self, identifier, sequence, receipt: Any, error: str | None) -> bool:
        current = self.state.module_pending.get(identifier)
        if current is None or current["sequence"] != sequence:
            return False
        if error or not _receipt_ok(receipt or {}):
            self.state.module_pending.pop(identifier, None)
            self.state.module_errors[identifier] = error or _receipt_error(receipt, "Module change refused.")
            if self.state.alive:
                self.render_modules()
                self.request_read("modules", MODULES_DOOR, self.finish_modules)
        else:
            current["phase"] = "confirming"
            if self.state.alive:
                self.render_modules()
                self.request_read("modules", MODULES_DOOR, self.finish_modules)
        return False

    def mutate_module(self, identifier, payload, sequence) -> None:
        try:
            receipt = _toggle_module(identifier, payload, self.prompt_pin)
            self.post_to_ui(partial(self.finish_module_toggle, identifier, sequence), receipt, None)
        except Exception as error:
            self.post_to_ui(partial(self.finish_module_toggle, identifier, sequence), None, str(error))

    def open_modules(self, _button: Any) -> None:
        if self.state.alive and self.modules_dialog.get_parent() is None:
            self.modules_dialog.present(self.stack)
            self.request_read("modules", MODULES_DOOR, self.finish_modules)
            self.request_safe_mode()
