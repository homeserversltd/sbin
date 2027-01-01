"""Status and timer presentation, update check and run lifecycle."""
from __future__ import annotations

import re
import threading
from http.client import HTTPException
from time import monotonic, time
from typing import Any
from agathodaimon._nidus.path import shelf_version
from ._common import _HTTPRefusal, _background, _receipt_ok
from functools import partial
from dataclasses import dataclass
from ._harmonia_updates_doors import (
    CHECK_DOOR,
    HISTORY_DOOR,
    PLUG,
    STATUS_DOOR,
    STATUS_SCHEMA,
    TIMER_TOGGLE_DOOR,
    UPDATE_POLL_MS,
    UPDATE_WATCH_SECONDS,
    _attended_request,
    _has_history,
    _matches_read_schema,
    _update_now,
    parse_stored_update_check,
    parse_update_check_answer,
    update_behind_label,
)
from ._harmonia_updates_format import (
    _format_failure_copy_text,
    _local_time,
    _normalise_history,
    _parse_finished_at,
    _receipt_error,
    _text,
)


@dataclass
class UpdateWatch:
    sequence: int
    pressed_at: float
    shelf_at_press: str
    before_ids: set[str] | None = None


class UpdatesStatus:
    def last_update_failed(self) -> bool:
        history = self.state.history if self.state.history_ready else []
        latest = self._latest_run_failed(history)
        headline_failed = (self.state.headline or {}).get("state") == "failed"
        return latest if history and latest is not None else headline_failed

    def render_update_buttons(self) -> None:
        pending = self.software_update_count
        retry = self.last_update_failed() or self.update_retry
        update_primary = self.state.update_busy or (self.state.status_ready and (self.software_pending is True or retry))
        if not update_primary:
            self.check_button.add_css_class("suggested-action")
            self.check_button.add_css_class("pill")
            self.update_button.remove_css_class("suggested-action")
        else:
            self.check_button.remove_css_class("suggested-action")
            self.check_button.remove_css_class("pill")
            self.update_button.add_css_class("suggested-action")
        self.check_button.set_sensitive(not self.state.check_busy and not self.state.update_busy)
        if not self.state.update_busy:
            label = f"Update Now ({pending})" if pending else "Update Now"
            self.update_button.set_label("Try again" if retry and not self.software_pending else label)
            self.update_button.set_sensitive(self.state.status_ready and not self.state.check_busy)

    def restore_action_focus(self, widget: Any, had_focus: bool) -> None:
        root = widget.get_root()
        if had_focus and root is not None and root.get_focus() is None and widget.get_mapped() and widget.is_sensitive():
            widget.grab_focus()

    def append_failure_diagnostics(self, box: Any, failure: dict[str, Any]) -> None:
        module = _text(failure["module"]) or "Unknown module"
        signal = _text(failure["signal"]) or "No signal returned"
        summary = _text(failure.get("summary"))
        detail = _text(failure.get("detail"))
        title = self.Gtk.Label(label=f"{module}: {summary or signal}", xalign=0, wrap=True, selectable=True, hexpand=True)
        title.set_width_chars(1)
        title.set_wrap_mode(self.Pango.WrapMode.WORD_CHAR)
        title.add_css_class("heading" if summary else "monospace")
        box.append(title)
        if detail:
            detail_label = self.Gtk.Label(label=detail, xalign=0, wrap=True, selectable=True, hexpand=True)
            detail_label.set_width_chars(1)
            detail_label.set_wrap_mode(self.Pango.WrapMode.WORD_CHAR)
            detail_label.add_css_class("monospace")
            box.append(detail_label)
        if summary:
            signal_label = self.Gtk.Label(label=signal, xalign=0, wrap=True, selectable=True, hexpand=True)
            signal_label.set_width_chars(1)
            signal_label.set_wrap_mode(self.Pango.WrapMode.WORD_CHAR)
            signal_label.add_css_class("monospace")
            signal_label.add_css_class("dim-label")
            box.append(signal_label)

    def render_status(self) -> None:
        from gi.repository import Gio

        self.render_update_buttons()
        history_ready = self.state.history_ready
        history = self.state.history if history_ready else []
        empty_history = history_ready and not history
        latest_failed = self.last_update_failed()
        answer = self.state.headline
        headline = answer["headline"] if answer is not None else "Update status unavailable"
        state = answer["state"] if answer is not None else "unavailable"
        # The headline door's "waiting" describes config files, not software.
        # The stored software check is independent of the config headline.
        if latest_failed:
            state, headline = "failed", "Last update didn't finish"
        elif self.software_pending is True:
            state = "waiting"
            headline = update_behind_label(self.software_update_count, fallback="Updates available")
        elif self.software_pending is False:
            state, headline = "current", "Up to date"
        elif state == "waiting":
            headline = "Config changes waiting for you"
        elif state == "current":
            state, headline = "unchecked", "Check for software updates"
        elif empty_history and (self.software_check_known or headline == "No update runs recorded yet"):
            state, headline = "unchecked", "No updates checked yet"
        style = "success" if state == "current" else ""
        self.headline_label.set_text(headline)
        for css_class in ("success", "error"):
            self.headline_label.remove_css_class(css_class)
        if style:
            self.headline_label.add_css_class(style)
        if state == "current":
            icons, icon_style = ("emblem-ok-symbolic", "object-select-symbolic"), "success"
        elif state in ("failed", "unavailable"):
            icons, icon_style = ("dialog-warning-symbolic",), "dim-label"
        else:
            icons, icon_style = (PLUG["icon"], "system-software-update-symbolic", "folder-download-symbolic"), "accent"
        self.status_icon.set_from_gicon(Gio.ThemedIcon.new_from_names(icons))
        for css_class in ("success", "error", "accent", "dim-label"):
            self.status_icon.remove_css_class(css_class)
        self.status_icon.add_css_class(icon_style)

        if history:
            finished_at = history[0].get("finished_at")
            last_update = _local_time(finished_at)
            self.last_update_label.set_text(f"Last update: {last_update}")
            self.history_button.set_subtitle(
                f"Last run {last_update}" if isinstance(finished_at, str) else "Last run time unavailable"
            )
        elif empty_history:
            if self.software_checked_at is None:
                self.last_update_label.set_text("Check for updates to see if newer releases are available.")
            else:
                checked = _local_time(str(self.software_checked_at), unix_seconds=True)
                self.last_update_label.set_text(f"Last checked: {checked}")
            self.history_button.set_subtitle("No runs recorded")
        else:
            self.last_update_label.set_text("Last update time unavailable")
            self.history_button.set_subtitle("History unavailable")

        self.outcomes_caption.set_visible(not empty_history)
        self.outcomes_box.set_visible(not empty_history)
        self.outcomes_message.set_visible(not history_ready)
        if not history_ready:
            self.outcomes_message.set_text("History unavailable")
            self.outcomes_message.add_css_class("error")
        # Keep the buttons in place so a status redraw doesn't remove the focused mark.
        for index, button in enumerate(self.outcome_buttons):
            if index >= len(history):
                button.set_visible(False)
                continue
            run = history[index]
            outcome = run["outcome"]
            icon_name, style = {
                "ok": ("object-select-symbolic", "success"),
                "failed": ("dialog-error-symbolic", "error"),
                None: ("dialog-warning-symbolic", "dim-label"),
            }[outcome]
            mark = button.get_child()
            mark.set_from_icon_name(icon_name)
            for css_class in ("success", "error", "dim-label"):
                mark.remove_css_class(css_class)
            mark.add_css_class(style)
            tooltip = f"{_local_time(run['finished_at'])} · {outcome or 'unknown'}"
            button.set_tooltip_text(tooltip)
            button.update_property([self.Gtk.AccessibleProperty.LABEL], [f"Open update history: {tooltip}"])
            button.set_visible(True)

        self.render_update_feedback()

    def render_update_feedback(self) -> None:
        summary, diagnostics = "", []
        if not self.state.update_busy:
            if self.last_update_failed():
                summary = "You can keep using this device."
                if self.state.timer_known and self.state.timer_enabled:
                    summary += " It will try again at the next scheduled update."
                history = self.state.history if self.state.history_ready else []
                if history and history[0]["outcome"] == "failed":
                    diagnostics.extend(_format_failure_copy_text(history[0]["finished_at"], failure)
                                       for failure in history[0]["failures"])
            if not self.state.status_ready:
                summary += (" " if summary else "") + "Update controls aren't available right now."
            diagnostics.extend(filter(None, (self.state.status_error, self.update_diagnostic)))
        self.update_summary_label.set_text(summary)
        self.update_summary_label.set_visible(bool(summary))
        text = "\n\n".join(diagnostics)
        if text != self.technical_text.get_text():
            self.technical_details.set_expanded(False)
            self.technical_text.set_text(text)
        self.technical_details.set_visible(bool(text))

    def show_update_message(self, text: str, style: str="dim-label", *, running: bool=False, diagnostic: str="") -> None:
        self.update_diagnostic = diagnostic
        self.render_update_feedback()
        self.update_message_label.set_text(text)
        for css_class in ("success", "error", "dim-label"):
            self.update_message_label.remove_css_class(css_class)
        self.update_message_label.add_css_class(style)
        self.update_message_row.set_visible(bool(text))
        self.update_clock_label.set_visible(running)
        self.update_keep_on_label.set_visible(running)
        if text and hasattr(self.update_message_label, "announce"):
            announcement = f"{text} {self.update_keep_on_label.get_text()}" if running else text
            self.update_message_label.announce(announcement, self.Gtk.AccessibleAnnouncementPriority.MEDIUM)

    def _latest_run_failed(self, runs: list[dict[str, Any]]) -> bool | None:
        if not runs:
            return False
        if any(_parse_finished_at(run["finished_at"]) is None for run in runs):
            return None
        outcome = runs[0]["outcome"]
        return None if outcome is None else outcome == "failed"

    def render_timer(self) -> None:
        known = self.state.timer_known
        self.timer_switch.set_visible(known)
        self.timer_switch.set_sensitive(known and not self.state.timer_busy and self.state.timer_pending is None)
        if known:
            with self.timer_switch.handler_block(self.timer_handler):
                self.timer_switch.set_active(self.state.timer_enabled)
                self.timer_switch.set_state(self.state.timer_enabled)
        message = self.state.timer_message or "Install available updates automatically on schedule."
        self.timer_row.set_subtitle(self.GLib.markup_escape_text(message))
        self.render_schedule()
        self.render_update_feedback()

    def _refresh_headline(self) -> None:
        self.render_status()

    def finish_headline(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["headline"] or not self.state.alive:
            return False
        if (not error and isinstance(receipt, dict) and _receipt_ok(receipt)
                and isinstance(receipt.get("headline"), str) and isinstance(receipt.get("state"), str)):
            self.state.headline = receipt
        else:
            self.state.headline = None
        self.render_status()
        return False

    def finish_stored_check(self, receipt: Any, error: str | None, generation: int) -> bool:
        if (generation != self.reads["stored_check"] or not self.state.alive
                or self.state.check_busy or self.state.update_busy or error):
            return False
        known, pending, count, checked_at = parse_stored_update_check(receipt)
        if known:
            self.software_check_known = True
            self.software_pending = pending
            self.software_update_count = count
            self.software_checked_at = checked_at
            self.render_status()
        return False

    def finish_status(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["status"] or not self.state.alive:
            return False
        if error and self.state.update_busy:
            # A missed read during a restart does not revoke the last known control readiness.
            return False
        self.state.status_ready = False
        self.state.status_error = ""
        if error:
            self.state.status_error = error
        elif not _matches_read_schema(receipt, STATUS_SCHEMA, STATUS_DOOR) or not _receipt_ok(receipt):
            self.state.status_error = _receipt_error(receipt, "Update status read refused.")
        elif any(receipt.get(field) is not True for field in ("profilePresent", "statePresent", "routePresent")):
            self.state.status_error = _receipt_error(receipt, "Update status prerequisites are unavailable.")
        else:
            self.state.status_ready = True
        self._refresh_headline()
        return False

    def finish_timer(self, receipt: Any, error: str | None, generation: int) -> bool:
        if generation != self.reads["timer"] or not self.state.alive or self.state.timer_busy:
            return False
        self.state.timer_known = False
        if error:
            self.state.timer_message = error
        elif not isinstance(receipt, dict) or not _receipt_ok(receipt):
            self.state.timer_message = _receipt_error(receipt, "Automatic-update status read refused.")
        elif type(receipt.get("enabledBool")) is not bool and type(receipt.get("enabled")) is not bool:
            self.state.timer_message = _receipt_error(receipt, "Automatic-update status unavailable: enabled is not a boolean.")
        else:
            enabled = receipt["enabledBool"] if type(receipt.get("enabledBool")) is bool else receipt["enabled"]
            pending = self.state.timer_pending
            self.state.timer_enabled = enabled
            self.state.timer_known = True
            if pending is not None:
                if enabled != pending["requested"]:
                    self.state.timer_message = "Couldn't confirm the automatic-update change. Check the switch and try again."
                else:
                    self.state.timer_message = "Automatic-update setting confirmed."
                self.state.timer_pending = None
            else:
                self.state.timer_message = ""
        self.render_timer()
        return False

    def toggle_timer(self, _switch: Any, requested: bool) -> bool:
        if (
            type(requested) is not bool
            or not self.state.timer_known
            or self.state.timer_busy
            or self.state.timer_pending is not None
        ):
            return True
        previous = self.state.timer_enabled
        if requested == previous:
            return True
        self.state.timer_busy = True
        self.state.timer_pending = {"requested": requested}
        self.state.timer_message = "Saving automatic-update setting…"
        self.reads["timer"] += 1
        self.render_timer()
        payload = {"state": "on" if requested else "off"}

        threading.Thread(
            target=self.mutate_door,
            args=(TIMER_TOGGLE_DOOR, payload, partial(self.finish_timer_toggle, previous)),
            daemon=True,
        ).start()
        return True

    def finish_timer_toggle(self, previous, receipt: Any, error: str | None) -> bool:
        self.state.timer_busy = False
        if error or not _receipt_ok(receipt or {}):
            self.state.timer_pending = None
            self.state.timer_known = True
            self.state.timer_enabled = previous
            self.state.timer_message = error or _receipt_error(receipt, "Automatic-update change refused.")
        else:
            self.state.timer_known = False
            self.state.timer_message = "Confirming automatic-update setting…"
        if self.state.alive:
            self.render_timer()
            self.request_timer()
        return False

    def release_update_button(self) -> None:
        for name in ("update_clock_source", "update_poll_source"):
            if getattr(self.state, name) is not None:
                self.GLib.source_remove(getattr(self.state, name))
                setattr(self.state, name, None)
        self.update_spinner.stop()
        self.update_button.reset_state(self.Gtk.AccessibleState.BUSY)
        self.update_button.reset_property(self.Gtk.AccessibleProperty.LABEL)
        self.state.update_busy = False
        self.render_status()

    def check_updates(self, button: Any) -> None:
        if not self.state.alive or self.state.check_busy or self.state.update_busy:
            return
        had_focus = button.has_focus()
        self.state.check_sequence += 1
        sequence = self.state.check_sequence
        self.state.check_busy = True
        self.reads["stored_check"] += 1
        self.render_update_buttons()
        self.show_update_message("Checking for updates…")

        _background(self.GLib, lambda: _attended_request(CHECK_DOOR, {}, lambda: self.prompt_pin(partial(self.check_is_current, sequence))), partial(self.finish_check, button, had_focus, sequence))

    def check_is_current(self, sequence) -> bool:
        return self.state.alive and sequence == self.state.check_sequence

    def finish_check(self, button, had_focus, sequence, receipt: Any, error: str | None) -> bool:
        if not self.check_is_current(sequence):
            return False
        self.state.check_busy = False
        if not error and isinstance(receipt, dict) and _receipt_ok(receipt):
            pending, count = parse_update_check_answer(receipt)
            if pending is not None:
                self.software_check_known = True
                self.software_pending = pending
                self.software_update_count = count
                checked_at = receipt.get("checked_at")
                self.software_checked_at = checked_at if type(checked_at) is int else int(time())
            self.show_update_message("Update check finished.", "success")
        else:
            self.show_update_message("Could not check for updates. Try again in a moment.",
                                     diagnostic=error or _receipt_error(receipt, ""))
        self.render_status()
        self.restore_action_focus(button, had_focus)
        self.refresh_all()
        return False

    def update_now(self, _button: Any) -> None:
        if not self.state.alive or self.state.update_busy or self.state.check_busy or not self.state.status_ready:
            return
        pressed_at = monotonic()
        self.state.update_sequence += 1
        sequence = self.state.update_sequence
        self.state.update_busy = True
        self.reads["stored_check"] += 1
        self.update_retry = False
        self.render_update_buttons()
        # Hold activation in the handler, not by taking sensitivity or focus away.
        self.update_button.set_child(self.update_spinner)
        self.update_button.update_property([self.Gtk.AccessibleProperty.LABEL], ["An update is running."])
        self.update_button.update_state([self.Gtk.AccessibleState.BUSY], [True])
        self.update_spinner.start()
        self.show_update_message(f"Asking this {self.device} to update…")
        watch = UpdateWatch(sequence, pressed_at, shelf_version())
        threading.Thread(
            target=self.read_door,
            args=(HISTORY_DOOR, partial(self.finish_update_baseline, watch)),
            daemon=True,
        ).start()

    def update_is_current(self, watch: UpdateWatch) -> bool:
        return self.state.alive and self.state.update_busy and watch.sequence == self.state.update_sequence

    def settle_update(self, text: str, style: str="dim-label", *, diagnostic: str="", retry: bool=False) -> None:
        self.update_retry = retry
        self.release_update_button()
        self.show_update_message(text, style, diagnostic=diagnostic)

    def draw_update_clock(self, elapsed: int) -> None:
        minutes, seconds = divmod(elapsed, 60)
        self.update_clock_label.set_text(f"{minutes:02d}:{seconds:02d}")

    def tick_update_clock(self, watch: UpdateWatch) -> bool:
        if not self.update_is_current(watch):
            return False
        elapsed = int(monotonic() - watch.pressed_at)
        if elapsed >= UPDATE_WATCH_SECONDS:
            self.state.update_clock_source = None
            self.settle_update("No result has come yet. History will show it.")
            return False
        self.draw_update_clock(elapsed)
        return True

    def poll_update_history(self, watch: UpdateWatch) -> bool:
        if not self.update_is_current(watch):
            return False
        self.state.update_poll_source = None
        threading.Thread(
            target=self.read_door,
            args=(HISTORY_DOOR, partial(self.finish_update_poll, watch)),
            daemon=True,
        ).start()
        return False

    def finish_update_poll(self, watch: UpdateWatch, receipt: Any, error: str | None) -> bool:
        if not self.update_is_current(watch):
            return False
        runs = _normalise_history(receipt["runs"]) if not error and _has_history(receipt) else None
        if runs is not None:
            if watch.before_ids is None:
                # A run already in the first good look may have ended before the request.
                watch.before_ids = {run["run_id"] for run in runs}
            else:
                result = next((run for run in runs if run["run_id"] not in watch.before_ids
                               and run["outcome"] is not None), None)
                if result is not None:
                    self.finish_update_run(watch.shelf_at_press, result)
                    return False
        self.state.update_poll_source = self.GLib.timeout_add(UPDATE_POLL_MS, self.poll_update_history, watch)
        return False

    def finish_update_run(self, shelf_at_press, run: dict[str, Any]) -> None:
        if run["outcome"] == "ok":
            message, style = "The update finished.", "success"
            updated = run["updated_count"]
            if updated is not None:
                unit = "module" if updated == 1 else "modules"
                message += f" {updated} {unit} updated."
        else:
            message, style = "The update didn't finish. You can try again.", "dim-label"
        shelf_at_finish = shelf_version()
        if (shelf_at_press != shelf_at_finish
                and all(re.fullmatch(r"sha-[0-9a-fA-F]{40}", version)
                        for version in (shelf_at_press, shelf_at_finish))):
            message += "\nRestart Settings to use the new version."
        self.settle_update(message, style)
        self.refresh_all()

    def finish_update_request(self, watch: UpdateWatch, receipt: Any, error: str | None, no_answer: bool) -> bool:
        if not self.update_is_current(watch):
            return False
        state = receipt.get("state") if isinstance(receipt, dict) else None
        if no_answer:
            self.settle_update(f"This {self.device} did not answer. The update may not have started.",
                               diagnostic=error or "", retry=True)
        elif state == "busy" or (state != "failed" and _receipt_ok(receipt or {})):
            message = "An update is already running." if state == "busy" else "An update is running."
            self.draw_update_clock(int(monotonic() - watch.pressed_at))
            self.show_update_message(message, running=True)
            self.state.update_clock_source = self.GLib.timeout_add(1_000, self.tick_update_clock, watch)
            self.state.update_poll_source = self.GLib.timeout_add(UPDATE_POLL_MS, self.poll_update_history, watch)
        else:
            self.settle_update("Couldn't start the update. You can try again.",
                               diagnostic=error or _receipt_error(receipt, "Update request refused."), retry=True)
        return False

    def send_update(self, watch: UpdateWatch) -> None:
        if not self.update_is_current(watch):
            return
        try:
            receipt = _update_now(lambda: self.prompt_pin(partial(self.update_is_current, watch)))
        except Exception as error:
            no_answer = (not isinstance(error, _HTTPRefusal)
                         and isinstance(error.__cause__, (OSError, HTTPException)))
            self.post_to_ui(self.finish_update_request, watch, None, str(error), no_answer)
        else:
            self.post_to_ui(self.finish_update_request, watch, receipt, None, False)

    def finish_update_baseline(self, watch: UpdateWatch, receipt: Any, error: str | None) -> bool:
        if not self.update_is_current(watch):
            return False
        runs = _normalise_history(receipt["runs"]) if not error and _has_history(receipt) else None
        if runs is not None:
            watch.before_ids = {run["run_id"] for run in runs}
        threading.Thread(target=self.send_update, args=(watch,), daemon=True).start()
        return False
