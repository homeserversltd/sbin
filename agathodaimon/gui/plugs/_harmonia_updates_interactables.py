"""Pending and silenced files, diffs and attended actions."""
from __future__ import annotations

import re
import threading
from typing import Any, Callable
from ._common import _receipt_ok
from functools import partial
from ._harmonia_updates_doors import INTERACTABLES_DOOR, _interactable_action
from ._harmonia_updates_format import _interactable_time_line, _receipt_error, _text


class UpdatesInteractables:
    def diff_rows(self, diff: str) -> list[tuple[str, str, str]]:
        rows = []
        in_hunk = False
        for line in diff.splitlines():
            if not in_hunk and line.startswith((
                "--- ", "+++ ", "diff --git ", "index ", "new file mode ",
                "deleted file mode ", "old mode ", "new mode ",
                "similarity index ", "rename from ", "rename to ",
            )):
                continue
            match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
            if match:
                in_hunk = True
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                caption = f"Lines {start}–{start + count - 1}" if count else f"Lines {start} (no lines)"
                rows.append(("", caption, "caption"))
            elif line.startswith(("-", "+", " ")):
                sign = line[0] if line[0] != " " else ""
                rows.append((sign, line[1:], "error" if sign == "-" else "success" if sign == "+" else "dim-label"))
            else:
                rows.append(("", line, "dim-label"))
        return rows

    def append_interactable_file(self, card: Any, item: dict[str, Any], *, maximum: bool=False) -> None:
        title = self.Gtk.Label(label=_text(item.get("target_path")), xalign=0, wrap=True, selectable=True)
        title.set_focusable(False)
        title.add_css_class("title-4")
        card.append(title)
        if times := _interactable_time_line(item):
            self.append_message(card, times)
        diff = item.get("diff")
        rows = self.diff_rows(diff) if isinstance(diff, str) and diff else []
        if isinstance(diff, str) and diff:
            removed = sum(sign == "-" for sign, _, _ in rows)
            added = sum(sign == "+" for sign, _, _ in rows)
            counts = self.Gtk.Label(label=f"−{removed} +{added}", xalign=0)
            counts.add_css_class("dim-label")
            card.append(counts)
        section = item.get("slice")
        sentence = section.get("sentence") if isinstance(section, dict) else None
        if isinstance(sentence, str) and sentence:
            explanation = self.Gtk.Label(label=sentence, xalign=0, wrap=True, selectable=True)
            explanation.set_focusable(False)
            card.append(explanation)
        if not isinstance(diff, str) or not diff:
            self.append_message(card, "Diff unavailable")
            return
        scroller = self.Gtk.ScrolledWindow(hexpand=True, vexpand=True) if maximum else self.diff_preview_type()
        scroller.set_policy(self.Gtk.PolicyType.NEVER, self.Gtk.PolicyType.AUTOMATIC)
        lines = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL)
        visible_lines = 0
        for sign, text, style in rows:
            row = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
            mark = self.Gtk.Label(label=sign, xalign=0, valign=self.Gtk.Align.START, width_chars=1)
            mark.add_css_class("monospace")
            mark.add_css_class(style)
            row.append(mark)
            label = self.Gtk.Label(label=text, xalign=0, selectable=True, wrap=True, hexpand=True)
            label.set_focusable(False)
            label.set_width_chars(1)
            label.set_wrap_mode(self.Pango.WrapMode.WORD_CHAR)
            label.add_css_class("monospace")
            label.add_css_class(style)
            row.append(label)
            lines.append(row)
            if not maximum and visible_lines < 15:
                scroller.preview_rows.append(row)
                if style != "caption":
                    visible_lines += 1
        scroller.set_child(lines)
        card.append(scroller)

    def append_actions(self, box: Any, item: dict[str, Any], *, maximize: bool=False, in_dialog: bool=False) -> None:
        identifier = item["id"]
        actions = self.Gtk.Box(orientation=self.Gtk.Orientation.HORIZONTAL, spacing=8)
        if item["silenced"]:
            button = self.Gtk.Button(label="Ask Again", valign=self.Gtk.Align.CENTER)
            button.set_sensitive(identifier not in self.state.agree_busy)
            button.connect("clicked", self.set_silence, identifier, False)
            actions.append(button)
        else:
            button = self.Gtk.Button(label="Use New Version", valign=self.Gtk.Align.CENTER)
            button.set_sensitive(identifier not in self.state.agree_busy)
            button.connect("clicked", self.agree, identifier)
            actions.append(button)
            button = self.Gtk.Button(label="Keep Mine", valign=self.Gtk.Align.CENTER)
            button.set_sensitive(identifier not in self.state.agree_busy)
            button.connect("clicked", self.set_silence, identifier, True)
            actions.append(button)
        if maximize:
            button = self.Gtk.Button(label="Maximize", valign=self.Gtk.Align.CENTER)
            if in_dialog:
                button.connect("clicked", self.show_silenced_diff, identifier)
            else:
                button.connect("clicked", self.show_diff, identifier)
                self.state.max_buttons[identifier] = button
            actions.append(button)
            child = actions.get_first_child()
            while child is not None and not in_dialog:
                self.state.action_focus.append(child)
                child = child.get_next_sibling()
        box.append(actions)

    def mutate_interactable(self, action: str, identifier: str, callback: Callable[..., bool]) -> None:
        try:
            receipt = _interactable_action(action, identifier, self.prompt_pin)
            self.post_to_ui(callback, receipt, None)
        except Exception as error:
            self.post_to_ui(callback, None, str(error))

    def render_pending(self) -> None:
        expanded = {}
        child = self.pending_box.get_first_child()
        while child is not None:
            if isinstance(child, self.Adw.ExpanderRow):
                expanded[getattr(child, "_interactable_id", "")] = child.get_expanded()
            child = child.get_next_sibling()
        self.clear(self.pending_box)
        self.state.max_buttons = {}
        self.state.action_focus = []
        self.pending_group.set_visible(True)
        if not self.state.interactables_ready:
            self.append_message(
                self.pending_box,
                self.state.interactables_error or "Updates unavailable",
                error=True,
            )
            self.render_silenced()
            return
        visible_items = [item for item in self.state.interactables if not item["silenced"]]
        self.pending_group.set_title(f"Config changes waiting for you ({len(visible_items)})")
        self.pending_group.set_visible(bool(visible_items))
        for item in visible_items:
            identifier = item["id"]
            diff = item.get("diff")
            rows = self.diff_rows(diff) if isinstance(diff, str) and diff else []
            counts = f"−{sum(sign == '-' for sign, _, _ in rows)} +{sum(sign == '+' for sign, _, _ in rows)}"
            subtitle = " · ".join(part for part in (counts, _interactable_time_line(item)) if part)
            frame = self.Adw.ExpanderRow(title=self.GLib.markup_escape_text(_text(item.get("target_path"))),
                                    subtitle=self.GLib.markup_escape_text(subtitle),
                                    expanded=expanded.get(identifier, False))
            frame._interactable_id = identifier
            self.state.action_focus.append(frame)
            card = self.Gtk.Box(orientation=self.Gtk.Orientation.VERTICAL, spacing=8)
            for edge in ("top", "bottom", "start", "end"):
                getattr(card, f"set_margin_{edge}")(12)
            self.append_interactable_file(card, item)
            message = self.state.agree_messages.get(identifier, "")
            if message:
                message_label = self.Gtk.Label(label=message, xalign=0, wrap=True)
                message_label.add_css_class("error" if "refus" in message.lower() else "dim-label")
                card.append(message_label)

            self.append_actions(card, item, maximize=True)
            frame.add_row(card)
            self.pending_box.append(frame)
        self.render_silenced()
        if self.state.max_id is not None:
            self.render_max()

    def render_silenced(self) -> None:
        self.clear(self.silenced_box)
        items = [item for item in self.state.interactables if item["silenced"]] if self.state.interactables_ready else []
        self.silenced_button.set_subtitle(f"{len(items)} silenced")
        self.silenced_button.set_visible(bool(items))
        if not items:
            self.append_message(self.silenced_box, "Nothing is silenced.")
        for item in items:
            identifier = item["id"]
            frame, card = self.make_card()
            self.append_interactable_file(card, item)
            message = self.state.agree_messages.get(identifier, "")
            if message:
                self.append_message(card, message, error=True)
            self.append_actions(card, item, maximize=True, in_dialog=True)
            self.silenced_box.append(frame)

    def render_max(self) -> None:
        identifier = self.state.max_id
        item = next((item for item in self.state.interactables if item["id"] == identifier), None)
        if item is None:
            self.show_updates(None)
            return
        snapshot = (item, identifier in self.state.agree_busy, self.state.agree_messages.get(identifier, ""))
        if snapshot == self.state.max_rendered:
            return
        self.state.max_rendered = snapshot
        self.clear(self.max_page)
        back = self.Gtk.Button(label="Back to Updates", halign=self.Gtk.Align.START)
        back.connect("clicked", self.show_updates)
        self.max_page.append(back)
        self.append_interactable_file(self.max_page, item, maximum=True)
        message = self.state.agree_messages.get(identifier, "")
        if message:
            self.append_message(self.max_page, message, error=True)
        self.append_actions(self.max_page, item)

    def show_diff(self, _button: Any, identifier: str) -> None:
        self.state.max_id = identifier
        self.state.max_rendered = None
        self.render_max()
        self.stack.set_visible_child_name("diff")
        back = self.max_page.get_first_child()
        if back is not None:
            back.grab_focus()

    def show_silenced_diff(self, _button: Any, identifier: str) -> None:
        if self.silenced_dialog.get_parent() is not None:
            self.silenced_dialog.close()
        self.show_diff(_button, identifier)

    def _normalise_interactables(self, receipt: Any) -> list[dict[str, Any]] | None:
        if not isinstance(receipt, dict) or receipt.get("ok") is False:
            return None
        values = receipt.get("interactables")
        if not isinstance(values, list):
            return None
        result: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in values:
            if not isinstance(item, dict):
                return None
            if not _text(item.get("target_path")):
                continue
            identifier = _text(item.get("id"))
            if not identifier:
                return None
            if identifier in seen:
                continue
            seen.add(identifier)
            result.append({**item, "id": identifier, "silenced": item.get("silenced") is True})
        return result

    def finish_interactables(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["interactables"] or not self.state.alive:
            return False
        previous = (self.state.interactables_ready, self.state.interactables_error, self.state.interactables)
        self.state.interactables_ready = False
        self.state.interactables_error = ""
        if error:
            self.state.interactables_error = "Updates unavailable"
        else:
            values = self._normalise_interactables(receipt)
            if values is None:
                self.state.interactables_error = "Updates unavailable"
            else:
                self.state.interactables = values
                self.state.interactables_ready = True
        if previous != (self.state.interactables_ready, self.state.interactables_error, self.state.interactables):
            self.render_pending()
        self._refresh_headline()
        return False

    def agree(self, _button: Any, identifier: str) -> None:
        if identifier in self.state.agree_busy:
            return
        self.state.agree_sequence += 1
        sequence = self.state.agree_sequence
        self.state.agree_busy[identifier] = sequence
        self.state.agree_messages.pop(identifier, None)
        self.render_pending()
        action = "run"

        threading.Thread(target=self.mutate_interactable, args=(action, identifier, partial(self.finish_agree, identifier, sequence)), daemon=True).start()

    def finish_agree(self, identifier, sequence, receipt: Any, error: str | None) -> bool:
        if self.state.agree_busy.get(identifier) != sequence:
            return False
        self.state.agree_busy.pop(identifier, None)
        if error or not _receipt_ok(receipt or {}):
            self.state.agree_messages[identifier] = error or _receipt_error(receipt, "Agree request refused.")
        else:
            self.state.agree_messages.pop(identifier, None)
        if self.state.alive:
            self.render_pending()
            self.request_read("interactables", INTERACTABLES_DOOR, self.finish_interactables)
            self.request_headline()
        return False

    def set_silence(self, _button: Any, identifier: str, silenced: bool) -> None:
        if identifier in self.state.agree_busy:
            return
        self.state.agree_sequence += 1
        sequence = self.state.agree_sequence
        self.state.agree_busy[identifier] = sequence
        self.state.agree_messages.pop(identifier, None)
        self.render_pending()
        action = "silence" if silenced else "unsilence"

        threading.Thread(target=self.mutate_interactable, args=(action, identifier, partial(self.finish_silence, action, identifier, sequence)), daemon=True).start()

    def finish_silence(self, action, identifier, sequence, receipt: Any, error: str | None) -> bool:
        if self.state.agree_busy.get(identifier) != sequence:
            return False
        self.state.agree_busy.pop(identifier, None)
        if error or not _receipt_ok(receipt or {}):
            self.state.agree_messages[identifier] = error or _receipt_error(receipt, f"{action.capitalize()} request refused.")
        if self.state.alive:
            self.render_pending()
            if not error and _receipt_ok(receipt or {}):
                self.request_read("interactables", INTERACTABLES_DOOR, self.finish_interactables)
            self.request_headline()
        return False
