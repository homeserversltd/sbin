"""Harmonia Updates plug using Caduceus HTTP doors."""
from __future__ import annotations

import re
import threading
from datetime import datetime, timezone
from http.client import HTTPException
from time import monotonic
from typing import Any, Callable

from agathodaimon.cli import _shelf_version
from .notifications import _profile

from ._attendance import GATE, PIN_REFUSALS
from ._common import (
    _HTTPRefusal, _background, _direct_request, _read_gate_status, _receipt_ok, _refusal_signal, _request,
    _settings_request,
)


PLUG = {
    "id": "harmonia-updates",
    "title": "Updates",
    "icon": "software-update-available-symbolic",
    "order": 10,
    "parent": None,
}

STATUS_DOOR = "/api/v1/appliance/harmonia-update-engine/read-the-harmonia-update-profile-state-and-route-presence"
TIMER_DOOR = "/api/v1/update/service/status"
TIMER_TOGGLE_DOOR = "/api/v1/update/service/toggle"
SCHEDULE_DOOR = "/api/v1/update/schedule"
LEDGER_DOOR = "/api/v1/appliance/hyalos-appliance-log/list-one-page-of-the-appliance-log-by-its-offset-and-limit"
CHECK_DOOR = "/api/v1/appliance/harmonia-update-engine/verify-whether-a-harmonia-update-is-available-and-record-the-check"
UPDATE_DOOR = "/api/v1/appliance/harmonia-update-engine/converge-this-appliance-to-the-latest-harmonia-sources-now"
MODULES_DOOR = "/api/v1/appliance/harmonia-module-profile/list-all-modules-with-enabled-state-and-metadata"
MODULE_TOGGLE_DOOR = "/api/v1/appliance/harmonia-module-profile/set-one-module-enabled-state-by-its-id"
MODULE_MODE_DOOR = "/api/v1/update/module-mode"
HISTORY_DOOR = "/api/v1/appliance/harmonia-update-engine/list-every-harmonia-update-history-entry"
HEADLINE_DOOR = "/api/v1/appliance/harmonia-update-engine/read-the-update-headline-from-the-pending-interactable-files-and-the-last-run"
INTERACTABLES_DOOR = "/api/v1/appliance/harmonia-pending-interactables/list-every-pending-harmonia-interactable"
INTERACTABLE_RUN_DOOR = "/api/v1/appliance/harmonia-pending-interactables/run-one-pending-harmonia-interactable-by-its-id"
INTERACTABLE_SILENCE_DOOR = "/api/v1/appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-on-by-its-id"
INTERACTABLE_UNSILENCE_DOOR = "/api/v1/appliance/harmonia-pending-interactables/set-one-harmonia-interactable-silenced-off-by-its-id"
STATUS_SCHEMA = "caduceus.update.status.v1"
HISTORY_SCHEMA = "caduceus.update.history.v1"
UPDATE_POLL_MS = 3_000
UPDATE_WATCH_SECONDS = 30 * 60
_MODULE_CARD_CLASS: Any = None


def _matches_read_schema(receipt: Any, former: str, path: str) -> bool:
    if not isinstance(receipt, dict):
        return False
    schema = receipt.get("schema")
    if schema == former:
        return True
    if schema != "caduceus.staff.receipt.v1":
        return False
    noun, separator, verb = path.removeprefix("/api/v1/").rpartition("/")
    if not separator:
        noun, verb = verb, ""
    stop = receipt.get("stop")
    return isinstance(stop, dict) and stop.get("noun") == noun and stop.get("verb") == verb


def _attended_request(path: str, payload: dict[str, Any] | None,
                      prompt: Callable[[], str | None], *, precheck: bool = False,
                      flat: bool = False) -> dict[str, Any]:
    if precheck:
        gate = _read_gate_status()
        pin_state = gate.get("pin")
        if not isinstance(pin_state, dict) or type(pin_state.get("pin_required")) is not bool:
            raise RuntimeError("PIN switch unavailable")
        if pin_state["pin_required"] and not GATE.attendance:
            GATE.ask(prompt)
    def post() -> dict[str, Any]:
        return _settings_request(path, payload if payload is not None else {}) if flat else _request(
            path, "POST", payload, headers=GATE.headers())

    receipt = post()
    if not _receipt_ok(receipt) and _refusal_signal(receipt) in PIN_REFUSALS:
        GATE.ask(prompt)
        return post()
    return receipt


def _read_door(path: str) -> dict[str, Any]:
    return _request(path) if path == TIMER_DOOR else _settings_request(path, {})


def _update_now(prompt: Callable[[], str | None]) -> dict[str, Any]:
    return _attended_request(UPDATE_DOOR, {}, prompt, flat=True)


def _interactable_action(action: str, identifier: str, prompt: Callable[[], str | None]) -> dict[str, Any]:
    path = {"run": INTERACTABLE_RUN_DOOR, "silence": INTERACTABLE_SILENCE_DOOR,
            "unsilence": INTERACTABLE_UNSILENCE_DOOR}[action]
    return _attended_request(path, {"id": identifier}, prompt, precheck=True, flat=True)


def _toggle_timer(payload: dict[str, Any] | None, prompt: Callable[[], str | None]) -> dict[str, Any]:
    return _attended_request(TIMER_TOGGLE_DOOR, payload, prompt)


def _read_safe_modules() -> set[str]:
    receipt = _settings_request(MODULE_MODE_DOOR, {})
    if not _receipt_ok(receipt):
        raise RuntimeError(_receipt_error(receipt, "Safe mode status read refused."))
    safe_modules = receipt.get("safe_modules")
    if not isinstance(safe_modules, list) or any(not isinstance(module, str) for module in safe_modules):
        raise RuntimeError("Safe mode status unavailable: safe_modules is not a list of strings.")
    return set(safe_modules)


def _set_safe_mode(identifier: str, safe: bool, prompt: Callable[[], str | None]) -> dict[str, Any]:
    payload = {"module": identifier, "mode": "safe" if safe else "developer"}
    return _attended_request(MODULE_MODE_DOOR, payload, prompt, flat=True)


def _is_core_module(item: dict[str, Any], safe_modules: set[str] | None) -> bool:
    if isinstance(item.get("in_syzygy"), bool):
        return item["in_syzygy"] or item["id"] in (safe_modules or ())
    return item["id"] in (safe_modules or ())


def _toggle_module(identifier: str, payload: dict[str, Any], prompt: Callable[[], str | None]) -> dict[str, Any]:
    body = {"id": identifier, "state": "on" if payload["enabled"] else "off"}
    return _attended_request(MODULE_TOGGLE_DOOR, body, prompt, flat=True)


def _module_card_class(Gtk: Any) -> Any:
    global _MODULE_CARD_CLASS
    if _MODULE_CARD_CLASS is None:
        class ModuleSquareCardLayout(Gtk.LayoutManager):
            __gtype_name__ = "AgathodaimonHarmoniaModuleSquareCardLayout"

            def do_get_request_mode(self, widget: Any) -> Any:
                return Gtk.SizeRequestMode.HEIGHT_FOR_WIDTH

            def do_measure(
                self,
                widget: Any,
                orientation: Any,
                for_size: int,
            ) -> tuple[int, int, int, int]:
                content = widget.get_first_child()
                if content is None:
                    return 0, 0, -1, -1

                if orientation == Gtk.Orientation.HORIZONTAL:
                    minimum, _, _, _ = content.measure(orientation, for_size)
                    minimum = max(176, minimum)
                    natural = max(176, minimum)
                    return minimum, natural, -1, -1

                minimum, natural, _, _ = content.measure(orientation, for_size)
                square = max(176 if for_size < 0 else for_size, minimum)
                return square, max(square, natural), -1, -1

            def do_allocate(self, widget: Any, width: int, height: int, baseline: int) -> None:
                content = widget.get_first_child()
                if content is not None:
                    content.allocate(width, height, baseline, None)

        class ModuleSquareCard(Gtk.Box):
            __gtype_name__ = "AgathodaimonHarmoniaModuleSquareCard"

            def __init__(self) -> None:
                super().__init__(orientation=Gtk.Orientation.VERTICAL)
                self.set_layout_manager(ModuleSquareCardLayout())
                self.add_css_class("card")
                self.set_hexpand(True)
                self.set_vexpand(True)
                self.content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
                self.content.set_hexpand(True)
                self.content.set_vexpand(True)
                for edge in ("top", "bottom", "start", "end"):
                    getattr(self.content, f"set_margin_{edge}")(12)
                self.append(self.content)

        _MODULE_CARD_CLASS = ModuleSquareCard
    return _MODULE_CARD_CLASS


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _duration(milliseconds: int) -> str:
    seconds = round(milliseconds / 1000)
    if seconds < 60:
        return f"{max(seconds, 1)} s" if milliseconds else "0 s"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"


def _humanize(identifier: str) -> str:
    words = [word for word in re.split(r"[-_]+", identifier) if word]
    return " ".join(word[:1].upper() + word[1:] for word in words) or identifier


def _receipt_error(receipt: Any, fallback: str) -> str:
    if isinstance(receipt, dict):
        signal = _text(_refusal_signal(receipt))
        if signal:
            return signal
    return fallback


def _parse_finished_at(value: Any, *, unix_seconds: bool = False) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if unix_seconds and text.isdecimal():
        try:
            return datetime.fromtimestamp(int(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _local_time(value: Any, *, minutes: bool = False, unix_seconds: bool = False) -> str:
    parsed = _parse_finished_at(value, unix_seconds=unix_seconds)
    if parsed is None:
        return "" if minutes else "Time unavailable"
    if minutes:
        try:
            return parsed.astimezone().strftime("%Y-%m-%d %H:%M")
        except (OverflowError, OSError, ValueError):
            return ""
    local = parsed.astimezone()
    rendered = local.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    return rendered or local.isoformat(timespec="seconds")


_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _parse_calendar(value: str) -> tuple[int, int, int, int, int] | None:
    if value == "hourly":
        return 0, 0, 1, 3, 0
    match = re.fullmatch(r"(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?\*-\*-(\*|\d{2}) (\d{2}):(\d{2}):00", value)
    if not match:
        return None
    weekday, day, hour, minute = match.groups()
    hour, minute = int(hour), int(minute)
    if hour > 23 or minute > 59 or (weekday and day != "*"):
        return None
    if weekday:
        return 2, [name[:3] for name in _WEEKDAYS].index(weekday), 1, hour, minute
    if day == "*":
        return 1, 0, 1, hour, minute
    day_number = int(day)
    return (3, 0, day_number, hour, minute) if 1 <= day_number <= 28 else None


def _calendar_expression(preset: int, weekday: int, day: int, hour: int, minute: int) -> str:
    time = f"{hour:02d}:{minute:02d}:00"
    if preset == 0:
        return "hourly"
    if preset == 1:
        return f"*-*-* {time}"
    if preset == 2:
        return f"{_WEEKDAYS[weekday][:3]} *-*-* {time}"
    return f"*-*-{day:02d} {time}"


def _calendar_label(value: str) -> str:
    parsed = _parse_calendar(value)
    if parsed is None:
        return value
    preset, weekday, day, hour, minute = parsed
    time = f"{hour:02d}:{minute:02d}"
    if preset == 0:
        return "Every hour"
    if preset == 1:
        return f"Every day at {time}"
    if preset == 2:
        return f"Every {_WEEKDAYS[weekday]} at {time}"
    return f"Monthly on day {day} at {time}"


def _interactable_time_line(item: dict[str, Any]) -> str:
    changed = _local_time(item.get("reference_changed_at"), minutes=True)
    seen = _local_time(item.get("created_at"), minutes=True, unix_seconds=True)
    parts = [f"Changed by HomeServer {changed}"] if changed else []
    if seen and seen != changed:
        parts.append(f"Seen here {seen}")
    return " · ".join(parts)


def _run_sort_key(run: dict[str, Any]) -> tuple[int, float]:
    parsed = _parse_finished_at(run.get("finished_at"))
    if parsed is None:
        return (1, 0.0)
    return (0, -parsed.timestamp())


def _normalise_history(runs: list[Any]) -> list[dict[str, Any]] | None:
    normalized: list[dict[str, Any]] = []
    for item in runs:
        if not isinstance(item, dict):
            return None
        if not isinstance(item.get("run_id"), str):
            return None
        finished_at = item.get("finished_at")
        outcome = item.get("outcome")
        duration = item.get("duration_ms")
        module_count = item.get("module_count")
        updated_count = item.get("updated_count")
        updated = item.get("updated", [])
        updated_more = item.get("updated_more", 0)
        raw_failures = item.get("failures")
        if finished_at is not None and not isinstance(finished_at, str):
            return None
        if outcome not in (None, "ok", "failed"):
            return None
        if duration is not None and (type(duration) is not int or duration < 0):
            return None
        if module_count is not None and (type(module_count) is not int or module_count < 0):
            return None
        if updated_count is not None and (type(updated_count) is not int or updated_count < 0):
            return None
        if not isinstance(updated, list) or any(not isinstance(module, str) for module in updated):
            return None
        if type(updated_more) is not int or updated_more < 0:
            return None
        if not isinstance(raw_failures, list):
            return None
        failures: list[dict[str, str | None]] = []
        for failure in raw_failures:
            if not isinstance(failure, dict):
                return None
            module = failure.get("module")
            signal = failure.get("signal")
            if not isinstance(module, str) or not isinstance(signal, str):
                return None
            failures.append({
                "module": module, "signal": signal,
                "summary": _text(failure.get("summary")) or None,
                "detail": _text(failure.get("detail")) or None,
            })
        normalized.append(
            {
                "run_id": item["run_id"],
                "finished_at": finished_at,
                "outcome": outcome,
                "duration_ms": duration,
                "module_count": module_count,
                "updated_count": updated_count,
                "updated": updated,
                "updated_more": updated_more,
                "failures": failures,
            }
        )
    normalized.sort(key=_run_sort_key)
    return normalized


def _format_failure_copy_text(finished_at: Any, failure: dict[str, Any]) -> str:
    lines = []
    if timestamp := _text(finished_at):
        lines.append(f"Finished at: {timestamp}")
    lines.append(f"Module: {failure['module']}")
    if summary := _text(failure.get("summary")):
        lines.append(f"Summary: {summary}")
    if detail := _text(failure.get("detail")):
        lines.append(f"Detail: {detail}")
    lines.append(f"Signal: {failure['signal']}")
    return "\n".join(lines)


def _has_history(receipt: Any) -> bool:
    return (
        _matches_read_schema(receipt, HISTORY_SCHEMA, HISTORY_DOOR)
        and receipt.get("ok") is True
        and isinstance(receipt.get("runs"), list)
    )


def build_widget() -> Any:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, GLib, Gtk, Pango

    ModuleSquareCard = _module_card_class(Gtk)
    active_dialog: dict[str, Any] = {}

    reads = {name: 0 for name in (
        "status", "timer", "safe_mode", "modules", "interactables", "history", "headline", "schedule", "ledger",
    )}
    data: dict[str, Any] = {
        "alive": True,
        "status_ready": False,
        "status_error": "",
        "timer_known": False,
        "timer_enabled": False,
        "timer_busy": False,
        "timer_pending": None,
        "timer_message": "Reading Caduceus…",
        "schedule": None,
        "schedule_error": "",
        "schedule_busy": False,
        "ledger_offset": 0,
        "ledger_total": 0,
        "ledger_busy": False,
        "safe_modules": None,
        "safe_mode_pending": None,
        "safe_mode_read_error": "",
        "safe_mode_feedback": None,
        "modules_ready": False,
        "modules_error": "",
        "modules": [],
        "module_sequence": 0,
        "module_pending": {},
        "module_errors": {},
        "interactables_ready": False,
        "interactables_error": "",
        "interactables": [],
        "agree_sequence": 0,
        "agree_busy": {},
        "agree_messages": {},
        "history_ready": False,
        "history_error": "",
        "history": [],
        "headline": None,
        "check_busy": False,
        "check_sequence": 0,
        "update_busy": False,
        "update_sequence": 0,
        "update_clock_source": None,
        "update_poll_source": None,
        "refresh_source": None,
        "max_id": None,
        "max_rendered": None,
        "max_buttons": {},
        "action_focus": [],
    }

    stack = Gtk.Stack(hexpand=True, vexpand=True)
    updates_page = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
    updates_page.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    clamp = Adw.Clamp(maximum_size=900, tightening_threshold=600)
    updates_page.set_child(clamp)
    column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)
    for edge in ("top", "bottom", "start", "end"):
        getattr(column, f"set_margin_{edge}")(18)
    clamp.set_child(column)
    max_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, hexpand=True, vexpand=True)
    for edge in ("top", "bottom", "start", "end"):
        getattr(max_page, f"set_margin_{edge}")(12)
    stack.add_named(updates_page, "updates")
    stack.add_named(max_page, "diff")
    stack.set_visible_child_name("updates")

    def scroll_view(body: Any) -> Any:
        scroller = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(body)
        return scroller

    def make_dialog(title: str, width: int, *, scroll: bool = True) -> tuple[Any, Any]:
        dialog = Adw.Dialog(title=title, content_width=width, content_height=560)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for edge in ("top", "bottom", "start", "end"):
            getattr(body, f"set_margin_{edge}")(18)
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        view.set_content(scroll_view(body) if scroll else body)
        dialog.set_child(view)
        return dialog, body

    modules_dialog, modules_dialog_body = make_dialog("Update modules", 760)
    history_dialog, history_dialog_body = make_dialog("Update history", 640, scroll=False)
    schedule_dialog, schedule_body = make_dialog("Update schedule", 480, scroll=False)
    silenced_dialog, silenced_box = make_dialog("Silenced updates", 760)
    silenced_box.set_spacing(10)

    status_group = Adw.PreferencesGroup()
    column.append(status_group)
    status_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    status_card.add_css_class("card")
    status_group.add(status_card)
    status_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=18)
    for edge in ("top", "start", "end"):
        getattr(status_top, f"set_margin_{edge}")(18)
    status_card.append(status_top)
    status_icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
    status_icon.set_pixel_size(64)
    status_icon.set_valign(Gtk.Align.START)
    status_icon.add_css_class("dim-label")
    status_top.append(status_icon)
    status_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
    status_top.append(status_text)
    headline_label = Gtk.Label(label="Update status unavailable", xalign=0, single_line_mode=True, ellipsize=Pango.EllipsizeMode.END)
    headline_label.add_css_class("title-1")
    status_text.append(headline_label)
    last_update_label = Gtk.Label(label="Last update time unavailable", xalign=0, wrap=True)
    last_update_label.add_css_class("dim-label")
    status_text.append(last_update_label)
    hero_details = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    for edge in ("bottom", "start", "end"):
        getattr(hero_details, f"set_margin_{edge}")(18)
    status_card.append(hero_details)
    caption = Gtk.Label(label="Last 10 runs", xalign=0)
    caption.add_css_class("dim-label")
    hero_details.append(caption)
    outcomes_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
    hero_details.append(outcomes_box)
    outcomes_message = Gtk.Label(xalign=0, wrap=True)
    outcomes_box.append(outcomes_message)
    outcome_buttons = []
    for _ in range(10):
        button = Gtk.Button(child=Gtk.Image(), visible=False)
        button.add_css_class("flat")
        outcomes_box.append(button)
        outcome_buttons.append(button)
    failure_signals_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
    hero_details.append(failure_signals_box)
    status_error_label = Gtk.Label(xalign=0, wrap=True)
    status_error_label.add_css_class("error")
    hero_details.append(status_error_label)
    update_message_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    update_message_row.set_visible(False)
    hero_details.append(update_message_row)
    update_message_label = Gtk.Label(xalign=0, wrap=True)
    update_message_row.append(update_message_label)
    update_clock_label = Gtk.Label(xalign=0, valign=Gtk.Align.START)
    update_clock_label.add_css_class("monospace")
    update_clock_label.update_state([Gtk.AccessibleState.HIDDEN], [True])
    update_message_row.append(update_clock_label)
    device = {"hometv": "TV", "homesi": "HomeSI", "homeconsole": "HomeConsole"}.get(_profile(), "device")
    update_keep_on_label = Gtk.Label(label=f"Leave this {device} powered on.", xalign=0, wrap=True)
    update_keep_on_label.add_css_class("dim-label")
    update_keep_on_label.set_visible(False)
    hero_details.append(update_keep_on_label)
    update_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, valign=Gtk.Align.CENTER)
    hero_details.append(update_actions)
    check_button = Gtk.Button(label="Check for updates")
    update_button = Gtk.Button(label="Update Now (?)")
    update_button.add_css_class("suggested-action")
    update_button.add_css_class("pill")
    update_actions.append(update_button)
    update_actions.append(check_button)
    update_spinner = Gtk.Spinner()
    update_spinner.update_state([Gtk.AccessibleState.HIDDEN], [True])

    settings_group = Adw.PreferencesGroup(title="Automatic updates")
    column.append(settings_group)
    timer_row = Adw.ActionRow(title="Automatic updates", subtitle="Reading Caduceus…")
    settings_group.add(timer_row)
    timer_switch = Gtk.Switch(valign=Gtk.Align.CENTER)
    timer_switch.set_sensitive(False)
    timer_switch.set_visible(False)
    timer_switch.update_property([Gtk.AccessibleProperty.LABEL], ["Automatic updates"])
    timer_row.add_suffix(timer_switch)
    schedule_row = Adw.ActionRow(title="Schedule", subtitle="Reading Caduceus…", activatable=True)
    schedule_row.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
    settings_group.add(schedule_row)
    safe_mode_row = Adw.ActionRow(title="Safe mode", subtitle="Reading Caduceus…")
    settings_group.add(safe_mode_row)
    safe_info = Gtk.Button(icon_name="dialog-information-symbolic", valign=Gtk.Align.CENTER)
    safe_info.add_css_class("flat")
    safe_info.set_tooltip_text("Compare Safe mode and Developer mode")
    safe_info.update_property([Gtk.AccessibleProperty.LABEL], ["Compare Safe mode and Developer mode"])
    safe_mode_row.add_suffix(safe_info)
    safe_mode_switch = Gtk.Switch(valign=Gtk.Align.CENTER)
    safe_mode_switch.set_sensitive(False)
    safe_mode_switch.set_visible(False)
    safe_mode_switch.update_property([Gtk.AccessibleProperty.LABEL], ["Safe mode"])
    safe_mode_row.add_suffix(safe_mode_switch)

    pending_group = Adw.PreferencesGroup(description="An update changed these files, but your copy is different. Yes takes the new version; Silence keeps yours and stops asking.")
    column.append(pending_group)
    pending_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    pending_group.add(pending_box)
    more_group = Adw.PreferencesGroup(title="More")
    column.append(more_group)
    def more_row(title: str) -> Any:
        row = Adw.ActionRow(title=title, activatable=True)
        row.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
        more_group.add(row)
        return row
    modules_button = more_row("Modules")
    history_button = more_row("History")
    silenced_button = more_row("Silenced files")

    def make_module_flow() -> Any:
        return Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE, homogeneous=True,
            min_children_per_line=1, max_children_per_line=3, column_spacing=12, row_spacing=12,
        )

    module_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    breaker = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
    breaker.add_css_class("card")
    breaker.add_css_class("harmonia-updates-breaker")
    breaker_style = Gtk.CssProvider()
    breaker_css = (
        ".harmonia-updates-breaker.accent {"
        " background-color: mix(@card_bg_color, @accent_bg_color, 0.18);"
        " color: @card_fg_color;"
        " box-shadow: inset 0 0 0 2px alpha(@accent_color, 0.55); }"
        " .update-module-repo-pill {"
        " background-color: alpha(@card_fg_color, 0.08);"
        " border-radius: 999px; padding: 2px 6px; }"
    )
    if hasattr(breaker_style, "load_from_string"):
        breaker_style.load_from_string(breaker_css)
    else:
        breaker_style.load_from_data(breaker_css.encode("utf-8"))
    breaker_body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    for edge in ("top", "bottom", "start", "end"):
        getattr(breaker_body, f"set_margin_{edge}")(12)
    breaker.set_hexpand(True)
    breaker.append(breaker_body)
    module_box.append(breaker)

    breaker_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    breaker_title = Gtk.Label(label="Safe mode", xalign=0)
    breaker_title.add_css_class("title-4")
    breaker_bar.append(breaker_title)
    modules_safe_info = Gtk.Button(icon_name="dialog-information-symbolic", valign=Gtk.Align.CENTER)
    modules_safe_info.add_css_class("flat")
    compare_label = "Compare Safe mode and Developer mode"
    modules_safe_info.set_tooltip_text(compare_label)
    modules_safe_info.update_property([Gtk.AccessibleProperty.LABEL], [compare_label])
    breaker_bar.append(modules_safe_info)
    modules_safe_switch = Gtk.Switch(
        halign=Gtk.Align.END, valign=Gtk.Align.CENTER, hexpand=True, sensitive=False,
    )
    modules_safe_switch.update_property([Gtk.AccessibleProperty.LABEL], ["Safe mode"])
    breaker_bar.append(modules_safe_switch)
    breaker_body.append(breaker_bar)

    modules_safe_summary = Gtk.Label(xalign=0, single_line_mode=True, ellipsize=Pango.EllipsizeMode.END)
    breaker_body.append(modules_safe_summary)
    modules_safe_feedback = Gtk.Label(xalign=0, wrap=True, visible=False)
    breaker_body.append(modules_safe_feedback)
    core_module_flow = make_module_flow()
    breaker_body.append(core_module_flow)

    other_modules = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    other_modules_title = Gtk.Label(label="Other modules", xalign=0)
    other_modules_title.add_css_class("heading")
    other_modules.append(other_modules_title)
    other_module_flow = make_module_flow()
    other_modules.append(other_module_flow)
    module_box.append(other_modules)

    comparison_dialog = Adw.AlertDialog(heading="Safe mode vs Developer mode")
    comparison_dialog.add_response("close", "Close")
    comparison_dialog.set_default_response("close")
    comparison_dialog.set_close_response("close")
    comparison_columns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, homogeneous=True, spacing=20)
    for title, explanation in (
        ("Safe mode", "The core system follows the signed Fire Seal.\n\n"
                      "Failed updates roll back automatically.\n\n"
                      "External packages wait 7 days after release."),
        ("Developer mode", "Modules take their newest release right away.\n\n"
                           "There’s no automatic rollback on a failed step.\n\n"
                           "External packages update immediately."),
    ):
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        heading = Gtk.Label(label=title, xalign=0)
        heading.add_css_class("heading")
        column.append(heading)
        column.append(Gtk.Label(label=explanation, xalign=0, wrap=True, width_chars=18, max_width_chars=26))
        comparison_columns.append(column)
    comparison_dialog.set_extra_child(comparison_columns)
    modules_safe_info.connect("clicked", lambda button: comparison_dialog.present(button))
    safe_info.connect("clicked", lambda button: comparison_dialog.present(button))

    module_empty_label = Gtk.Label(label="No update modules were reported.", xalign=0, wrap=True)
    module_empty_label.add_css_class("dim-label")
    module_empty_label.set_visible(False)
    module_box.append(module_empty_label)
    module_error_label = Gtk.Label(xalign=0, wrap=True)
    module_error_label.add_css_class("error")
    module_box.append(module_error_label)
    modules_dialog_body.append(module_box)
    module_layout: list[tuple[str, str, str, str, bool]] | None = None
    module_controls: dict[str, tuple[Any, int, Any, Any]] = {}

    history_views = Adw.ViewStack(vexpand=True)
    history_switcher = Adw.ViewSwitcher(stack=history_views, halign=Gtk.Align.CENTER)
    history_dialog_body.append(history_switcher)
    history_dialog_body.append(history_views)
    recent_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    history_views.add_titled(recent_page, "recent", "Recent runs")
    ledger_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    history_views.add_titled(ledger_page, "ledger", "Ledger")
    ledger_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    ledger_page.append(scroll_view(ledger_box))
    ledger_footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    ledger_page.append(ledger_footer)
    ledger_previous = Gtk.Button(label="Previous")
    ledger_next = Gtk.Button(label="Next")
    ledger_refresh = Gtk.Button(label="Refresh")
    ledger_page_label = Gtk.Label(label="Page 1 of 1 (0 entries)", hexpand=True)
    for widget in (ledger_previous, ledger_page_label, ledger_next, ledger_refresh):
        ledger_footer.append(widget)
    history_filter = Gtk.DropDown.new_from_strings(["All modules"])
    history_filter.set_halign(Gtk.Align.START)
    history_filter.update_property([Gtk.AccessibleProperty.LABEL], ["Filter by module"])
    recent_page.append(history_filter)
    history_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    recent_page.append(scroll_view(history_box))
    history_module_ids: list[str] = []

    preset_picker = Gtk.DropDown.new_from_strings(["Every hour", "Every day", "Once a week", "Once a month"])
    preset_picker.update_property([Gtk.AccessibleProperty.LABEL], ["Frequency"])
    schedule_body.append(preset_picker)
    weekday_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    weekday_row.append(Gtk.Label(label="Weekday", hexpand=True, xalign=0))
    weekday_picker = Gtk.DropDown.new_from_strings(list(_WEEKDAYS))
    weekday_picker.update_property([Gtk.AccessibleProperty.LABEL], ["Weekday"])
    weekday_row.append(weekday_picker)
    schedule_body.append(weekday_row)
    day_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    day_row.append(Gtk.Label(label="Day of month", hexpand=True, xalign=0))
    day_picker = Gtk.SpinButton.new_with_range(1, 28, 1)
    day_picker.update_property([Gtk.AccessibleProperty.LABEL], ["Day of month"])
    day_row.append(day_picker)
    schedule_body.append(day_row)
    time_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    time_row.append(Gtk.Label(label="Time", hexpand=True, xalign=0))
    hour_picker = Gtk.SpinButton.new_with_range(0, 23, 1)
    minute_picker = Gtk.SpinButton.new_with_range(0, 59, 1)
    hour_picker.update_property([Gtk.AccessibleProperty.LABEL], ["Hour"])
    minute_picker.update_property([Gtk.AccessibleProperty.LABEL], ["Minute"])
    time_row.append(hour_picker)
    time_row.append(Gtk.Label(label=":"))
    time_row.append(minute_picker)
    schedule_body.append(time_row)
    schedule_summary = Gtk.Label(xalign=0, wrap=True)
    schedule_body.append(schedule_summary)
    schedule_feedback = Gtk.Label(xalign=0, wrap=True)
    schedule_body.append(schedule_feedback)
    schedule_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
    schedule_cancel = Gtk.Button(label="Cancel")
    schedule_save = Gtk.Button(label="Save schedule")
    schedule_save.add_css_class("suggested-action")
    schedule_actions.append(schedule_cancel)
    schedule_actions.append(schedule_save)
    schedule_body.append(schedule_actions)

    def clear(box: Any) -> None:
        child = box.get_first_child()
        while child is not None:
            following = child.get_next_sibling()
            box.remove(child)
            child = following

    def append_message(box: Any, message: str, *, error: bool = False) -> Any:
        label = Gtk.Label(label=message, xalign=0, wrap=True)
        label.add_css_class("error" if error else "dim-label")
        box.append(label)
        return label

    def make_card() -> tuple[Any, Any]:
        """Return a card and its padded body."""
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        card.add_css_class("card")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for edge in ("top", "bottom", "start", "end"):
            getattr(body, f"set_margin_{edge}")(16)
        card.append(body)
        return card, body

    def diff_rows(diff: str) -> list[tuple[str, str, str]]:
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

    class DiffPreview(Gtk.ScrolledWindow):
        def __init__(self) -> None:
            super().__init__(hexpand=True)
            self.preview_rows = []

        def do_get_request_mode(self) -> Any:
            return Gtk.SizeRequestMode.HEIGHT_FOR_WIDTH

        def do_measure(self, orientation: Any, for_size: int) -> tuple[int, int, int, int]:
            minimum, natural, minimum_baseline, natural_baseline = Gtk.ScrolledWindow.do_measure(
                self, orientation, for_size
            )
            if orientation == Gtk.Orientation.HORIZONTAL:
                return minimum, natural, -1, -1
            if orientation == Gtk.Orientation.VERTICAL and self.preview_rows:
                width = max(1, for_size - 32) if for_size >= 0 else -1
                needed = sum(row.measure(orientation, width)[1] for row in self.preview_rows)
                minimum = max(minimum, needed)
                natural = max(minimum, needed)
            return minimum, natural, minimum_baseline, natural_baseline

    def append_interactable_file(card: Any, item: dict[str, Any], *, maximum: bool = False) -> None:
        title = Gtk.Label(label=_text(item.get("target_path")), xalign=0, wrap=True, selectable=True)
        title.set_focusable(False)
        title.add_css_class("title-4")
        card.append(title)
        if times := _interactable_time_line(item):
            append_message(card, times)
        diff = item.get("diff")
        rows = diff_rows(diff) if isinstance(diff, str) and diff else []
        if isinstance(diff, str) and diff:
            removed = sum(sign == "-" for sign, _, _ in rows)
            added = sum(sign == "+" for sign, _, _ in rows)
            counts = Gtk.Label(label=f"−{removed} +{added}", xalign=0)
            counts.add_css_class("dim-label")
            card.append(counts)
        section = item.get("slice")
        sentence = section.get("sentence") if isinstance(section, dict) else None
        if isinstance(sentence, str) and sentence:
            explanation = Gtk.Label(label=sentence, xalign=0, wrap=True, selectable=True)
            explanation.set_focusable(False)
            card.append(explanation)
        if not isinstance(diff, str) or not diff:
            append_message(card, "Diff unavailable")
            return
        scroller = Gtk.ScrolledWindow(hexpand=True, vexpand=True) if maximum else DiffPreview()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        lines = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        visible_lines = 0
        for sign, text, style in rows:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            mark = Gtk.Label(label=sign, xalign=0, valign=Gtk.Align.START, width_chars=1)
            mark.add_css_class("monospace")
            mark.add_css_class(style)
            row.append(mark)
            label = Gtk.Label(label=text, xalign=0, selectable=True, wrap=True, hexpand=True)
            label.set_focusable(False)
            label.set_width_chars(1)
            label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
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

    def append_actions(box: Any, item: dict[str, Any], *, maximize: bool = False,
                       in_dialog: bool = False) -> None:
        identifier = item["id"]
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        if item["silenced"]:
            button = Gtk.Button(label="Unsilence", valign=Gtk.Align.CENTER)
            button.set_sensitive(identifier not in data["agree_busy"])
            button.connect("clicked", set_silence, identifier, False)
            actions.append(button)
        else:
            button = Gtk.Button(label="Yes", valign=Gtk.Align.CENTER)
            button.set_sensitive(identifier not in data["agree_busy"])
            button.connect("clicked", agree, identifier)
            actions.append(button)
            button = Gtk.Button(label="Silence", valign=Gtk.Align.CENTER)
            button.set_sensitive(identifier not in data["agree_busy"])
            button.connect("clicked", set_silence, identifier, True)
            actions.append(button)
        if maximize:
            button = Gtk.Button(label="Maximize", valign=Gtk.Align.CENTER)
            if in_dialog:
                button.connect("clicked", show_silenced_diff, identifier)
            else:
                button.connect("clicked", show_diff, identifier)
                data["max_buttons"][identifier] = button
            actions.append(button)
            child = actions.get_first_child()
            while child is not None and not in_dialog:
                data["action_focus"].append(child)
                child = child.get_next_sibling()
        box.append(actions)

    def post_to_ui(callback: Callable[..., bool], *args: Any) -> None:
        try:
            GLib.idle_add(callback, *args)
        except RuntimeError:
            return

    def read_door(path: str, callback: Callable[..., bool], *args: Any) -> None:
        try:
            receipt = _read_door(path)
            post_to_ui(callback, receipt, None, *args)
        except Exception as error:  # transport failures remain visible in the pane
            post_to_ui(callback, None, str(error), *args)

    def mutate_door(
        path: str,
        payload: dict[str, Any] | None,
        callback: Callable[..., bool],
        *args: Any,
    ) -> None:
        try:
            if path == TIMER_TOGGLE_DOOR:
                receipt = _toggle_timer(payload, prompt_pin)
            else:
                receipt = _attended_request(path, payload, prompt_pin)
            post_to_ui(callback, receipt, None, *args)
        except Exception as error:  # transport failures remain visible in the pane
            post_to_ui(callback, None, str(error), *args)

    def prompt_pin(current: Callable[[], bool] | None = None) -> str | None:
        done = threading.Event()
        answer: list[str | None] = [None]

        def show() -> bool:
            if not data["alive"] or (current is not None and not current()):
                done.set()
                return False
            dialog = Adw.AlertDialog(heading="Appliance PIN", body="Enter your PIN to continue.")
            entry = Gtk.PasswordEntry()
            entry.set_show_peek_icon(False)
            dialog.set_extra_child(entry)
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("continue", "Continue")
            dialog.set_default_response("continue")
            dialog.set_close_response("cancel")
            active_dialog["dialog"] = dialog

            def responded(_dialog: Any, response: str) -> None:
                if response == "continue":
                    answer[0] = entry.get_text()
                entry.set_text("")
                active_dialog.clear()
                done.set()

            dialog.connect("response", responded)
            def activate(_entry: Any) -> None:
                dialog.emit("response", "continue")
                dialog.close()

            entry.connect("activate", activate)
            dialog.present(stack)
            entry.grab_focus()
            return False

        GLib.idle_add(show)
        done.wait()
        pin = answer.pop()
        return pin if current is None or current() else None

    def mutate_interactable(action: str, identifier: str, callback: Callable[..., bool]) -> None:
        try:
            receipt = _interactable_action(action, identifier, prompt_pin)
            post_to_ui(callback, receipt, None)
        except Exception as error:
            post_to_ui(callback, None, str(error))

    def render_update_buttons() -> None:
        check_button.set_sensitive(not data["check_busy"] and not data["update_busy"])
        if not data["update_busy"]:
            pending = [item for item in data["interactables"] if not item["silenced"]]
            count_text = str(len(pending)) if data["interactables_ready"] else "?"
            update_button.set_label(f"Update Now ({count_text})")
            update_button.set_sensitive(data["status_ready"] and not data["check_busy"])

    def restore_action_focus(widget: Any, had_focus: bool) -> None:
        root = widget.get_root()
        if had_focus and root is not None and root.get_focus() is None and widget.get_mapped() and widget.is_sensitive():
            widget.grab_focus()

    def append_failure_diagnostics(box: Any, failure: dict[str, Any], *, overview: bool = False) -> None:
        module = _text(failure["module"]) or "Unknown module"
        signal = _text(failure["signal"]) or "No signal returned"
        summary = _text(failure.get("summary"))
        detail = _text(failure.get("detail"))
        if overview:
            module = module[:61].rstrip() + "…" if len(module) > 64 else module
            text = summary or signal
            limit = 240 if summary else 180
            text = text[:limit - 1].rstrip() + "…" if len(text) > limit else text
        else:
            text = summary or signal
        title = Gtk.Label(label=f"{module}: {text}", xalign=0, wrap=True, selectable=True, hexpand=True)
        title.set_width_chars(1)
        title.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        title.add_css_class("error" if overview else "monospace" if not summary else "heading")
        box.append(title)
        if detail:
            detail_label = Gtk.Label(label=detail, xalign=0, wrap=True, selectable=True, hexpand=True)
            detail_label.set_width_chars(1)
            detail_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            detail_label.add_css_class("monospace")
            box.append(detail_label)
        if summary:
            signal_label = Gtk.Label(label=signal, xalign=0, wrap=True, selectable=True, hexpand=True)
            signal_label.set_width_chars(1)
            signal_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            signal_label.add_css_class("monospace")
            signal_label.add_css_class("dim-label")
            box.append(signal_label)

    def render_status() -> None:
        render_update_buttons()
        latest_failed = _latest_run_failed(data["history"]) if data["history_ready"] else None
        answer = data["headline"]
        headline = answer["headline"] if answer is not None else "Update status unavailable"
        state = answer["state"] if answer is not None else "unavailable"
        style = "error" if state in ("failed", "unavailable") else "success" if state == "current" else ""
        headline_label.set_text(headline)
        for css_class in ("success", "error"):
            headline_label.remove_css_class(css_class)
        if style:
            headline_label.add_css_class(style)
        if state == "current":
            icon_name, icon_style = "object-select-symbolic", "success"
        elif style == "error":
            icon_name, icon_style = "dialog-error-symbolic", "error"
        else:
            icon_name, icon_style = PLUG["icon"], "accent"
        status_icon.set_from_icon_name(icon_name)
        for css_class in ("success", "error", "accent", "dim-label"):
            status_icon.remove_css_class(css_class)
        status_icon.add_css_class(icon_style)

        history = data["history"] if data["history_ready"] else []
        if history and isinstance(history[0].get("finished_at"), str):
            last_update_label.set_text(f"Last update: {_local_time(history[0]['finished_at'])}")
            history_button.set_subtitle(f"Last run {_local_time(history[0]['finished_at'])}")
        else:
            last_update_label.set_text("Last update time unavailable")
            history_button.set_subtitle("No runs recorded" if data["history_ready"] else "History unavailable")

        outcomes_message.set_visible(not history)
        if not history:
            ready = data["history_ready"]
            outcomes_message.set_text("No update runs recorded" if ready else "History unavailable")
            outcomes_message.remove_css_class("error" if ready else "dim-label")
            outcomes_message.add_css_class("dim-label" if ready else "error")
        # Keep the buttons in place so a status redraw doesn't remove the focused mark.
        for index, button in enumerate(outcome_buttons):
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
            button.update_property([Gtk.AccessibleProperty.LABEL], [f"Open update history: {tooltip}"])
            button.set_visible(True)

        clear(failure_signals_box)
        if latest_failed is True and history:
            failures = history[0]["failures"]
            if failures:
                for failure in failures[:3]:
                    append_failure_diagnostics(failure_signals_box, failure, overview=True)
                if len(failures) > 3:
                    more_label = Gtk.Label(label="Further failure signals are in History.", xalign=0, wrap=True)
                    more_label.add_css_class("dim-label")
                    failure_signals_box.append(more_label)
            else:
                append_message(failure_signals_box, "No failure signal was returned.", error=True)

        status_error = data["status_error"]
        if not data["status_ready"] and not status_error:
            status_error = "Update status unavailable."
        status_error_label.set_text(status_error)
        status_error_label.set_visible(bool(status_error) and not data["update_busy"])

    def show_update_message(text: str, style: str = "dim-label", *, running: bool = False) -> None:
        update_message_label.set_text(text)
        for css_class in ("success", "error", "dim-label"):
            update_message_label.remove_css_class(css_class)
        update_message_label.add_css_class(style)
        update_message_row.set_visible(bool(text))
        update_clock_label.set_visible(running)
        update_keep_on_label.set_visible(running)
        if text and hasattr(update_message_label, "announce"):
            announcement = f"{text} {update_keep_on_label.get_text()}" if running else text
            update_message_label.announce(announcement, Gtk.AccessibleAnnouncementPriority.MEDIUM)

    def _latest_run_failed(runs: list[dict[str, Any]]) -> bool | None:
        if not runs:
            return False
        if any(_parse_finished_at(run["finished_at"]) is None for run in runs):
            return None
        outcome = runs[0]["outcome"]
        return None if outcome is None else outcome == "failed"

    def render_timer() -> None:
        known = data["timer_known"]
        timer_switch.set_visible(known)
        timer_switch.set_sensitive(known and not data["timer_busy"] and data["timer_pending"] is None)
        if known:
            timer_switch.set_active(data["timer_enabled"])
        message = data["timer_message"] or "Install available updates automatically on schedule."
        timer_row.set_subtitle(GLib.markup_escape_text(message))
        render_schedule()

    def render_safe_modes() -> None:
        safe_modules = data["safe_modules"]
        enabled = "harmonia" in safe_modules if safe_modules is not None else None
        pending = data["safe_mode_pending"] is not None
        safe_mode_switch.set_visible(enabled is not None)
        for switch, handler in ((safe_mode_switch, safe_mode_handler), (modules_safe_switch, modules_safe_handler)):
            with switch.handler_block(handler):
                switch.set_active(enabled is True)
                switch.set_state(enabled is True)
            switch.set_sensitive(enabled is not None and not pending)

        read_error = enabled is None and bool(data["safe_mode_read_error"])
        if enabled is None:
            summary = "Could not read Safe mode settings." if read_error else "Reading Safe mode settings…"
        elif enabled:
            summary = "On — holds core updates to the signed Fire Seal with automatic rollback."
        else:
            summary = "Off — new releases install right away, with no automatic rollback."
        if enabled:
            breaker.add_css_class("accent")
        else:
            breaker.remove_css_class("accent")
        feedback = ("Saving Safe mode setting…", False) if pending else data["safe_mode_feedback"]
        message, error = feedback if feedback is not None else (summary, read_error)
        safe_mode_row.set_subtitle(GLib.markup_escape_text(message))
        for label, text, failed in (
            (modules_safe_summary, summary, read_error),
            (modules_safe_feedback, message if feedback is not None else "", error),
        ):
            label.set_text(text)
            label.remove_css_class("dim-label" if failed else "error")
            label.add_css_class("error" if failed else "dim-label")
        modules_safe_feedback.set_visible(feedback is not None)

    def module_locked_by_safe_mode(item: dict[str, Any]) -> bool:
        safe_modules = data["safe_modules"] or set()
        return (item["enabled"] is True and "harmonia" in safe_modules
                and _is_core_module(item, safe_modules))

    def render_module_setting(item: dict[str, Any]) -> None:
        identifier = item["id"]
        switch, handler, setting_label, error_label = module_controls[identifier]
        pending = data["module_pending"].get(identifier)
        known = type(item["enabled"]) is bool
        locked = module_locked_by_safe_mode(item)
        enabled = pending["requested"] if pending is not None else item["enabled"] is True
        with switch.handler_block(handler):
            switch.set_active(enabled)
            switch.set_state(enabled)
        # Keep keyboard focus while saving an unlocked setting; toggle_module holds repeats.
        switch.set_sensitive(known and not locked)
        switch.update_state([Gtk.AccessibleState.BUSY], [pending is not None])
        if pending is not None:
            message = "Waiting for Caduceus confirmation…"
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
        error_message = data["module_errors"].get(identifier, "")
        error_label.set_text(error_message)
        error_label.set_visible(bool(error_message))

    def render_modules() -> None:
        nonlocal module_layout
        ready = data["modules_ready"]
        items = data["modules"] if ready else []
        error = data["modules_error"] or ("" if ready else "Update modules unavailable.")
        modules_button.set_subtitle(GLib.markup_escape_text(f"{sum(item['enabled'] is True for item in items)} enabled" if ready else error))
        module_error_label.set_text(error)
        module_error_label.set_visible(bool(error))
        module_empty_label.set_visible(ready and not items)

        layout = [(item["id"], _text(item["title"]), _text(item["summary"]),
                   _text(item.get("repo")) or item["id"], _is_core_module(item, data["safe_modules"]))
                  for item in items]
        # A switch's pending or confirmed value must not replace its focused card.
        if layout != module_layout:
            module_layout = layout
            focused_module = next(
                (identifier for identifier, control in module_controls.items() if control[0].has_focus()), None,
            )
            module_controls.clear()
            clear(core_module_flow)
            clear(other_module_flow)
            for identifier, title, summary, repo_tag, core in layout:
                card = ModuleSquareCard()
                content = card.content
                title = title or _humanize(identifier)
                header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                title_label = Gtk.Label(label=title, xalign=0, wrap=True, hexpand=True)
                title_label.add_css_class("title-4")
                header.append(title_label)
                repo_label = Gtk.Label(label=repo_tag, xalign=1, valign=Gtk.Align.START)
                for css_class in ("monospace", "dim-label", "update-module-repo-pill"):
                    repo_label.add_css_class(css_class)
                header.append(repo_label)
                content.append(header)
                if summary:
                    summary_label = Gtk.Label(label=summary, xalign=0, wrap=True)
                    summary_label.add_css_class("dim-label")
                    content.append(summary_label)

                setting_label = Gtk.Label(xalign=0, wrap=True, visible=False)
                content.append(setting_label)
                control_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                control_row.set_vexpand(True)
                control_row.set_valign(Gtk.Align.END)
                control_row.append(Gtk.Label(label="Enabled", xalign=0, hexpand=True))
                module_switch = Gtk.Switch(valign=Gtk.Align.CENTER)
                module_switch.update_property([Gtk.AccessibleProperty.LABEL], [f"Enable {title} module"])
                control_row.append(module_switch)
                content.append(control_row)
                handler = module_switch.connect("state-set", toggle_module, identifier)
                error_label = Gtk.Label(xalign=0, wrap=True, visible=False)
                error_label.add_css_class("error")
                content.append(error_label)
                module_controls[identifier] = module_switch, handler, setting_label, error_label
                flow = core_module_flow if core else other_module_flow
                flow.append(card)
            core_module_flow.set_visible(core_module_flow.get_first_child() is not None)
            other_modules.set_visible(other_module_flow.get_first_child() is not None)
            if focused_module in module_controls:
                target = module_controls[focused_module][0]

                def restore_module_focus() -> bool:
                    restore_action_focus(target, True)
                    return False

                GLib.idle_add(restore_module_focus)
        for item in items:
            render_module_setting(item)

    def render_pending() -> None:
        expanded = {}
        child = pending_box.get_first_child()
        while child is not None:
            if isinstance(child, Adw.ExpanderRow):
                expanded[getattr(child, "_interactable_id", "")] = child.get_expanded()
            child = child.get_next_sibling()
        clear(pending_box)
        data["max_buttons"] = {}
        data["action_focus"] = []
        pending_group.set_visible(True)
        if not data["interactables_ready"]:
            append_message(
                pending_box,
                data["interactables_error"] or "Updates unavailable",
                error=True,
            )
            render_silenced()
            return
        visible_items = [item for item in data["interactables"] if not item["silenced"]]
        pending_group.set_title(f"Config changes waiting for you ({len(visible_items)})")
        pending_group.set_visible(bool(visible_items))
        for item in visible_items:
            identifier = item["id"]
            diff = item.get("diff")
            rows = diff_rows(diff) if isinstance(diff, str) and diff else []
            counts = f"−{sum(sign == '-' for sign, _, _ in rows)} +{sum(sign == '+' for sign, _, _ in rows)}"
            subtitle = " · ".join(part for part in (counts, _interactable_time_line(item)) if part)
            frame = Adw.ExpanderRow(title=GLib.markup_escape_text(_text(item.get("target_path"))),
                                    subtitle=GLib.markup_escape_text(subtitle),
                                    expanded=expanded.get(identifier, False))
            frame._interactable_id = identifier
            data["action_focus"].append(frame)
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            for edge in ("top", "bottom", "start", "end"):
                getattr(card, f"set_margin_{edge}")(12)
            append_interactable_file(card, item)
            message = data["agree_messages"].get(identifier, "")
            if message:
                message_label = Gtk.Label(label=message, xalign=0, wrap=True)
                message_label.add_css_class("error" if "refus" in message.lower() else "dim-label")
                card.append(message_label)

            append_actions(card, item, maximize=True)
            frame.add_row(card)
            pending_box.append(frame)
        render_silenced()
        if data["max_id"] is not None:
            render_max()

    def render_silenced() -> None:
        clear(silenced_box)
        items = [item for item in data["interactables"] if item["silenced"]] if data["interactables_ready"] else []
        silenced_button.set_subtitle(f"{len(items)} silenced")
        silenced_button.set_visible(bool(items))
        if not items:
            append_message(silenced_box, "Nothing is silenced.")
        for item in items:
            identifier = item["id"]
            frame, card = make_card()
            append_interactable_file(card, item)
            message = data["agree_messages"].get(identifier, "")
            if message:
                append_message(card, message, error=True)
            append_actions(card, item, maximize=True, in_dialog=True)
            silenced_box.append(frame)

    def render_max() -> None:
        identifier = data["max_id"]
        item = next((item for item in data["interactables"] if item["id"] == identifier), None)
        if item is None:
            show_updates(None)
            return
        snapshot = (item, identifier in data["agree_busy"], data["agree_messages"].get(identifier, ""))
        if snapshot == data["max_rendered"]:
            return
        data["max_rendered"] = snapshot
        clear(max_page)
        back = Gtk.Button(label="Back to Updates", halign=Gtk.Align.START)
        back.connect("clicked", show_updates)
        max_page.append(back)
        append_interactable_file(max_page, item, maximum=True)
        message = data["agree_messages"].get(identifier, "")
        if message:
            append_message(max_page, message, error=True)
        append_actions(max_page, item)

    def show_diff(_button: Any, identifier: str) -> None:
        data["max_id"] = identifier
        data["max_rendered"] = None
        render_max()
        stack.set_visible_child_name("diff")
        back = max_page.get_first_child()
        if back is not None:
            back.grab_focus()

    def show_silenced_diff(_button: Any, identifier: str) -> None:
        if silenced_dialog.get_parent() is not None:
            silenced_dialog.close()
        show_diff(_button, identifier)

    def render_history() -> None:
        clear(history_box)
        if not data["history_ready"]:
            append_message(
                history_box,
                data["history_error"] or "Update history unavailable.",
                error=True,
            )
            return
        if not data["history"]:
            append_message(history_box, "No update runs are recorded.")
            return
        selected = selected_history_module()
        runs = [run for run in data["history"] if selected is None or selected in run["updated"]
                or any(failure["module"] == selected for failure in run["failures"])]
        if not runs:
            append_message(history_box, "No update runs match this module.")
        for run in runs:
            frame, card = make_card()
            outcome = run["outcome"]
            title_text = {"ok": "Update completed", "failed": "Update failed", None: "Outcome unavailable"}[outcome]
            header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            title_label = Gtk.Label(label=title_text, hexpand=True, xalign=0, wrap=True)
            title_label.add_css_class("title-4")
            title_label.add_css_class(
                "success" if outcome == "ok" else "error" if outcome == "failed" else "dim-label"
            )
            header.append(title_label)
            time_label = Gtk.Label(
                label=_local_time(run["finished_at"]), xalign=1, halign=Gtk.Align.END, valign=Gtk.Align.CENTER,
            )
            time_label.add_css_class("dim-label")
            time_label.add_css_class("caption")
            time_label.add_css_class("numeric")
            header.append(time_label)
            card.append(header)

            duration = run["duration_ms"]
            module_count = run["module_count"]
            updated_count = run["updated_count"]
            details = [f"took {_duration(duration)}" if duration is not None else "Duration unavailable"]
            details.append(f"{module_count} modules" if module_count is not None else "Module count unavailable")
            details.append(f"{updated_count} updated" if updated_count is not None else "Updated count unavailable")
            details_label = Gtk.Label(label=" · ".join(details), xalign=0, wrap=True)
            details_label.add_css_class("dim-label")
            card.append(details_label)

            if run["updated"] or run["updated_more"]:
                changed = ", ".join(run["updated"])
                if run["updated_more"]:
                    changed += f" (+{run['updated_more']} more)" if changed else f"(+{run['updated_more']} more)"
                card.append(Gtk.Label(label=f"Updated: {changed}", xalign=0, wrap=True))

            if outcome == "failed" and not run["failures"]:
                append_message(card, "No failure signal was returned.", error=True)
            for failure in run["failures"]:
                failure_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                failure_content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
                append_failure_diagnostics(failure_content, failure)
                failure_row.append(failure_content)
                copy_button = Gtk.Button(label="Copy", valign=Gtk.Align.CENTER)
                clipboard_text = _format_failure_copy_text(run.get("finished_at"), failure)
                copy_button.connect("clicked", copy_failure, clipboard_text)
                failure_row.append(copy_button)
                card.append(failure_row)
            history_box.append(frame)

    def selected_history_module() -> str | None:
        selected = history_filter.get_selected()
        return history_module_ids[selected - 1] if 0 < selected <= len(history_module_ids) else None

    def sync_history_filter() -> None:
        nonlocal history_module_ids
        known = {item["id"] for item in data["modules"]}
        for run in data["history"]:
            known.update(module for module in run["updated"] if module)
            known.update(failure["module"] for failure in run["failures"] if failure["module"])
        modules = sorted(known)
        if modules == history_module_ids:
            return
        selected = selected_history_module()
        history_module_ids = modules
        with history_filter.handler_block(history_filter_handler):
            history_filter.set_model(Gtk.StringList.new(["All modules", *modules]))
            history_filter.set_selected(modules.index(selected) + 1 if selected in modules else 0)
        if selected is not None and selected not in modules:
            render_history()

    def copy_failure(_button: Any, text: str) -> None:
        display = _button.get_display()
        if display is not None:
            display.get_clipboard().set(text)

    def render_schedule() -> None:
        calendar = data["schedule"]
        label = _calendar_label(calendar) if isinstance(calendar, str) else (data["schedule_error"] or "Reading schedule…")
        if isinstance(calendar, str) and label and data["timer_known"] and not data["timer_enabled"]:
            if label.startswith(("Every ", "Monthly ")):
                label = label[0].lower() + label[1:]
            label = "Off · would run " + label
        schedule_row.set_subtitle(GLib.markup_escape_text(label))
        schedule_row.set_sensitive(isinstance(calendar, str) and not data["schedule_busy"])

    def finish_schedule(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["schedule"] or not data["alive"]:
            return False
        if not error and isinstance(receipt, dict) and _receipt_ok(receipt) and _text(receipt.get("calendar")):
            data["schedule"] = receipt["calendar"]
            data["schedule_error"] = ""
        else:
            data["schedule"] = None
            data["schedule_error"] = error or _receipt_error(receipt, "Update schedule unavailable.")
        render_schedule()
        return False

    def schedule_changed(*_args: Any) -> None:
        preset = preset_picker.get_selected()
        weekday_row.set_visible(preset == 2)
        day_row.set_visible(preset == 3)
        time_row.set_visible(preset != 0)
        calendar = _calendar_expression(preset, weekday_picker.get_selected(), day_picker.get_value_as_int(),
                                        hour_picker.get_value_as_int(), minute_picker.get_value_as_int())
        schedule_summary.set_text(_calendar_label(calendar))

    def open_schedule(_row: Any) -> None:
        if not data["alive"] or data["schedule_busy"] or schedule_dialog.get_parent() is not None:
            return
        parsed = _parse_calendar(data["schedule"] or "") or (0, 0, 1, 3, 0)
        preset, weekday, day, hour, minute = parsed
        preset_picker.set_selected(preset)
        weekday_picker.set_selected(weekday)
        day_picker.set_value(day)
        hour_picker.set_value(hour)
        minute_picker.set_value(minute)
        schedule_feedback.set_text("")
        schedule_changed()
        schedule_dialog.present(stack)

    def save_schedule(_button: Any) -> None:
        if data["schedule_busy"]:
            return
        calendar = _calendar_expression(preset_picker.get_selected(), weekday_picker.get_selected(),
                                        day_picker.get_value_as_int(), hour_picker.get_value_as_int(),
                                        minute_picker.get_value_as_int())
        data["schedule_busy"] = True
        schedule_dialog.set_can_close(False)
        schedule_cancel.set_sensitive(False)
        reads["schedule"] += 1
        generation = reads["schedule"]
        schedule_save.set_sensitive(False)
        schedule_feedback.set_text("Saving schedule…")
        render_schedule()
        def current() -> bool:
            return data["alive"] and generation == reads["schedule"]
        def saved(receipt: Any, error: str | None) -> bool:
            if not current():
                return False
            if error or not isinstance(receipt, dict) or not _receipt_ok(receipt):
                data["schedule_busy"] = False
                schedule_dialog.set_can_close(True)
                schedule_cancel.set_sensitive(True)
                schedule_save.set_sensitive(True)
                schedule_feedback.set_text(error or _receipt_error(receipt, "Schedule change refused."))
                render_schedule()
                return False
            schedule_feedback.set_text("Confirming schedule…")
            def confirmed(observed: Any, read_error: str | None) -> bool:
                if not current():
                    return False
                data["schedule_busy"] = False
                schedule_dialog.set_can_close(True)
                schedule_cancel.set_sensitive(True)
                schedule_save.set_sensitive(True)
                if (not read_error and isinstance(observed, dict) and _receipt_ok(observed)
                        and observed.get("calendar") == calendar):
                    data["schedule"] = calendar
                    data["schedule_error"] = ""
                    schedule_dialog.close()
                else:
                    schedule_feedback.set_text("Could not confirm the schedule.")
                render_schedule()
                return False
            _background(GLib, lambda: _settings_request(SCHEDULE_DOOR, {}), confirmed)
            return False
        _background(GLib, lambda: _attended_request(SCHEDULE_DOOR, {"calendar": calendar},
                                                    lambda: prompt_pin(current), flat=True), saved)

    def request_ledger(offset: int) -> None:
        if not data["alive"] or data["ledger_busy"] or history_dialog.get_parent() is None:
            return
        data["ledger_busy"] = True
        reads["ledger"] += 1
        generation = reads["ledger"]
        clear(ledger_box)
        append_message(ledger_box, "Reading ledger…")
        ledger_previous.set_sensitive(False)
        ledger_next.set_sensitive(False)
        ledger_refresh.set_sensitive(False)
        def current() -> bool:
            return (data["alive"] and generation == reads["ledger"] and history_dialog.get_parent() is not None
                    and history_views.get_visible_child_name() == "ledger")
        def finished(receipt: Any, error: str | None) -> bool:
            if not current():
                return False
            data["ledger_busy"] = False
            clear(ledger_box)
            ledger_refresh.set_sensitive(True)
            if (error or not isinstance(receipt, dict) or not _receipt_ok(receipt)
                    or not isinstance(receipt.get("rows"), list)
                    or type(receipt.get("total_lines")) is not int or receipt["total_lines"] < 0):
                append_message(ledger_box, error or _receipt_error(receipt, "Ledger unavailable."), error=True)
                return False
            if any(not isinstance(item, dict) or
                   (item.get("signal") is not None and not isinstance(item.get("signal"), str))
                   for item in receipt["rows"]):
                append_message(ledger_box, "Ledger returned an invalid entry.", error=True)
                return False
            total = receipt["total_lines"]
            if offset > 0 and offset >= total:
                # The ledger can shrink between page requests. Re-read the
                # last extant page instead of displaying a nonexistent page.
                request_ledger(((total - 1) // 20) * 20 if total else 0)
                return False
            data["ledger_offset"] = offset
            data["ledger_total"] = total
            pages = max(1, (total + 19) // 20)
            ledger_page_label.set_text(f"Page {offset // 20 + 1} of {pages} ({total} entries)")
            ledger_previous.set_sensitive(offset > 0)
            ledger_next.set_sensitive(offset + 20 < total)
            if not receipt["rows"]:
                append_message(ledger_box, "No ledger entries recorded.")
            for item in receipt["rows"]:
                frame, body = make_card()
                head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                title = " · ".join(filter(None, (_text(item.get("target")), _text(item.get("verb"))))) or "Deed"
                title_label = Gtk.Label(label=title, xalign=0, wrap=True, hexpand=True)
                title_label.add_css_class("title-4")
                head.append(title_label)
                time_label = Gtk.Label(label=_local_time(item.get("at")), xalign=1)
                time_label.add_css_class("dim-label")
                head.append(time_label)
                body.append(head)
                outcome = _text(item.get("outcome")) or "unknown"
                outcome_label = Gtk.Label(label=outcome, xalign=0)
                outcome_label.add_css_class("success" if outcome in ("ok", "success", "changed") else "error" if outcome in ("failed", "error") else "dim-label")
                body.append(outcome_label)
                meta = []
                if kind := _text(item.get("kind")):
                    meta.append(kind)
                duration = item.get("duration_ms")
                if type(duration) is int and duration >= 0:
                    meta.append(_duration(duration))
                if meta:
                    append_message(body, " · ".join(meta))
                signal = _text(item.get("signal"))
                if signal and signal != "none":
                    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                    label = Gtk.Label(label=signal, xalign=0, wrap=True, selectable=True, hexpand=True)
                    row.append(label)
                    copy = Gtk.Button(label="Copy")
                    copy.connect("clicked", copy_failure, signal)
                    row.append(copy)
                    body.append(row)
                elif item.get("trouble") or outcome in ("failed", "error"):
                    copy = Gtk.Button(label="Copy", halign=Gtk.Align.START)
                    copy.connect("clicked", copy_failure, f"{title} · {outcome}")
                    body.append(copy)
                ledger_box.append(frame)
            return False
        _background(GLib, lambda: _attended_request(LEDGER_DOOR, {"organ": "harmonia", "offset": offset, "limit": 20},
                                                    lambda: prompt_pin(current), flat=True), finished)

    def _refresh_headline() -> None:
        render_status()

    def finish_headline(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["headline"] or not data["alive"]:
            return False
        if (not error and isinstance(receipt, dict) and _receipt_ok(receipt)
                and isinstance(receipt.get("headline"), str) and isinstance(receipt.get("state"), str)):
            data["headline"] = receipt
        else:
            data["headline"] = None
        render_status()
        return False

    def finish_status(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["status"] or not data["alive"]:
            return False
        if error and data["update_busy"]:
            # A missed read during a restart does not revoke the last known control readiness.
            return False
        data["status_ready"] = False
        data["status_error"] = ""
        if error:
            data["status_error"] = error
        elif not _matches_read_schema(receipt, STATUS_SCHEMA, STATUS_DOOR) or not _receipt_ok(receipt):
            data["status_error"] = _receipt_error(receipt, "Update status read refused.")
        elif any(receipt.get(field) is not True for field in ("profilePresent", "statePresent", "routePresent")):
            data["status_error"] = _receipt_error(receipt, "Update status prerequisites are unavailable.")
        else:
            data["status_ready"] = True
        _refresh_headline()
        return False

    def finish_timer(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["timer"] or not data["alive"] or data["timer_busy"]:
            return False
        data["timer_known"] = False
        if error:
            data["timer_message"] = error
        elif not isinstance(receipt, dict) or not _receipt_ok(receipt):
            data["timer_message"] = _receipt_error(receipt, "Automatic-update status read refused.")
        elif type(receipt.get("enabledBool")) is not bool and type(receipt.get("enabled")) is not bool:
            data["timer_message"] = _receipt_error(receipt, "Automatic-update status unavailable: enabled is not a boolean.")
        else:
            enabled = receipt["enabledBool"] if type(receipt.get("enabledBool")) is bool else receipt["enabled"]
            pending = data["timer_pending"]
            data["timer_enabled"] = enabled
            data["timer_known"] = True
            if pending is not None:
                if enabled != pending["requested"]:
                    data["timer_message"] = "Automatic-update change was not confirmed by Caduceus."
                else:
                    data["timer_message"] = "Automatic-update setting confirmed."
                data["timer_pending"] = None
            else:
                data["timer_message"] = ""
        render_timer()
        return False

    def finish_modules(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["modules"] or not data["alive"]:
            return False
        previous = (data["modules_ready"], data["modules_error"], data["modules"],
                    dict(data["module_pending"]), dict(data["module_errors"]))
        data["modules_ready"] = False
        data["modules_error"] = ""
        if error:
            data["modules_error"] = error
        elif not isinstance(receipt, dict) or not _receipt_ok(receipt) or not isinstance(receipt.get("modules"), list):
            data["modules_error"] = _receipt_error(receipt, "Update-module read refused.")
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
            data["modules"] = modules
            data["modules_ready"] = True
            for identifier, pending in list(data["module_pending"].items()):
                observed = next((item["enabled"] for item in modules if item["id"] == identifier), None)
                if pending["phase"] == "confirming" and type(observed) is bool:
                    data["module_pending"].pop(identifier, None)
                    if observed != pending["requested"]:
                        data["module_errors"][identifier] = "Module change was not confirmed by Caduceus."
                    else:
                        data["module_errors"].pop(identifier, None)
        current = (data["modules_ready"], data["modules_error"], data["modules"],
                   data["module_pending"], data["module_errors"])
        if previous != current:
            render_modules()
        sync_history_filter()
        return False

    def _normalise_interactables(receipt: Any) -> list[dict[str, Any]] | None:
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

    def finish_interactables(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["interactables"] or not data["alive"]:
            return False
        previous = (data["interactables_ready"], data["interactables_error"], data["interactables"])
        data["interactables_ready"] = False
        data["interactables_error"] = ""
        if error:
            data["interactables_error"] = "Updates unavailable"
        else:
            values = _normalise_interactables(receipt)
            if values is None:
                data["interactables_error"] = "Updates unavailable"
            else:
                data["interactables"] = values
                data["interactables_ready"] = True
        if previous != (data["interactables_ready"], data["interactables_error"], data["interactables"]):
            render_pending()
        _refresh_headline()
        return False

    def finish_history(receipt: Any, error: str | None, generation: int) -> bool:
        if generation != reads["history"] or not data["alive"]:
            return False
        previous = (data["history_ready"], data["history_error"], data["history"])
        data["history_ready"] = False
        data["history_error"] = ""
        if error:
            data["history_error"] = error
        elif not _has_history(receipt):
            data["history_error"] = _receipt_error(receipt, "Update history unavailable.")
        else:
            runs = _normalise_history(receipt["runs"])
            if runs is None:
                data["history_error"] = "Update history response was invalid."
            else:
                data["history"] = runs[:10]
                data["history_ready"] = True
        if previous != (data["history_ready"], data["history_error"], data["history"]):
            sync_history_filter()
            render_history()
        _refresh_headline()
        return False

    def request_read(name: str, path: str, callback: Callable[..., bool]) -> None:
        reads[name] += 1
        generation = reads[name]
        threading.Thread(
            target=read_door,
            args=(path, callback, generation),
            daemon=True,
        ).start()

    def request_timer() -> None:
        if data["timer_busy"]:
            return
        request_read("timer", TIMER_DOOR, finish_timer)

    def observe_safe_modes(safe_modules: set[str] | None, error: str | None) -> None:
        changed = data["safe_modules"] != safe_modules
        data["safe_modules"] = safe_modules
        data["safe_mode_read_error"] = error or ""
        if changed:
            render_modules()
        render_safe_modes()

    def request_safe_mode() -> None:
        if data["safe_mode_pending"] is not None:
            return
        reads["safe_mode"] += 1
        generation = reads["safe_mode"]

        def finish(safe_modules: set[str] | None, error: str | None) -> bool:
            if generation == reads["safe_mode"] and data["alive"]:
                data["safe_mode_feedback"] = None
                observe_safe_modes(safe_modules, error)
            return False

        _background(GLib, _read_safe_modules, finish)

    def request_headline() -> None:
        request_read("headline", HEADLINE_DOOR, finish_headline)

    def refresh_status() -> None:
        if not data["alive"]:
            return
        request_read("status", STATUS_DOOR, finish_status)
        request_read("interactables", INTERACTABLES_DOOR, finish_interactables)
        request_headline()
        request_timer()
        if not data["schedule_busy"]:
            request_read("schedule", SCHEDULE_DOOR, finish_schedule)

    def refresh_all() -> None:
        if not data["alive"]:
            return
        refresh_status()
        request_read("modules", MODULES_DOOR, finish_modules)
        request_read("history", HISTORY_DOOR, finish_history)
        request_safe_mode()

    def toggle_timer(_switch: Any, requested: bool) -> bool:
        if (
            type(requested) is not bool
            or not data["timer_known"]
            or data["timer_busy"]
            or data["timer_pending"] is not None
        ):
            return True
        previous = data["timer_enabled"]
        if requested == previous:
            return True
        data["timer_busy"] = True
        data["timer_pending"] = {"requested": requested}
        data["timer_message"] = "Saving automatic-update setting…"
        reads["timer"] += 1
        render_timer()
        payload = {"state": "on" if requested else "off"}

        def finish(receipt: Any, error: str | None) -> bool:
            data["timer_busy"] = False
            if error or not _receipt_ok(receipt or {}):
                data["timer_pending"] = None
                data["timer_known"] = True
                data["timer_enabled"] = previous
                data["timer_message"] = error or _receipt_error(receipt, "Automatic-update change refused.")
            else:
                data["timer_known"] = False
                data["timer_message"] = "Confirming automatic-update setting with Caduceus…"
            if data["alive"]:
                render_timer()
                request_timer()
            return False

        threading.Thread(
            target=mutate_door,
            args=(TIMER_TOGGLE_DOOR, payload, finish),
            daemon=True,
        ).start()
        return True

    def toggle_safe_mode(switch: Any, requested: bool, identifier: str) -> bool:
        safe_modules = data["safe_modules"]
        if (not data["alive"] or safe_modules is None or data["safe_mode_pending"] is not None
                or requested == (identifier in safe_modules)):
            return True
        # The two device switches share one write and readback.
        had_focus = switch.has_focus()
        data["safe_mode_pending"] = identifier
        data["safe_mode_feedback"] = None
        reads["safe_mode"] += 1
        generation = reads["safe_mode"]
        render_safe_modes()

        def current() -> bool:
            return generation == reads["safe_mode"] and data["alive"]

        def finish(receipt: Any, error: str | None) -> bool:
            saved = not error and isinstance(receipt, dict) and _receipt_ok(receipt)

            def confirm(observed: set[str] | None, read_error: str | None) -> bool:
                data["safe_mode_pending"] = None
                if not current():
                    if data["alive"]:
                        request_safe_mode()
                    return False
                if not saved:
                    message, failed = "Could not save the Safe mode setting.", True
                elif observed is None or (identifier in observed) != requested:
                    message, failed = "Could not confirm the Safe mode setting.", True
                else:
                    message, failed = "Safe mode confirmed." if requested else "Developer mode confirmed.", False
                data["safe_mode_feedback"] = (message, failed)
                observe_safe_modes(observed, read_error)
                restore_action_focus(switch, had_focus)
                return False

            # Even a failed write reply can leave the setting changed. Observe; never retry the change here.
            _background(GLib, _read_safe_modules, confirm)
            return False

        _background(GLib, lambda: _set_safe_mode(identifier, requested, lambda: prompt_pin(current)), finish)
        return True

    def toggle_module(switch: Any, requested: bool, identifier: str) -> bool:
        if type(requested) is not bool:
            return True
        pending = data["module_pending"].get(identifier)
        if pending is not None:
            # GTK moves the slider before emitting state-set, even for a repeat.
            control = module_controls.get(identifier)
            if control is not None and control[0] is switch:
                with switch.handler_block(control[1]):
                    switch.set_active(pending["requested"])
            return True
        item = next((module for module in data["modules"] if module["id"] == identifier), None)
        if item is None or type(item["enabled"]) is not bool:
            return True
        previous = item["enabled"]
        if requested == previous:
            return True
        if not requested and module_locked_by_safe_mode(item):
            control = module_controls.get(identifier)
            if control is not None and control[0] is switch:
                render_module_setting(item)
            return True
        data["module_sequence"] += 1
        sequence = data["module_sequence"]
        data["module_pending"][identifier] = {
            "sequence": sequence,
            "requested": requested,
            "phase": "saving",
        }
        data["module_errors"].pop(identifier, None)
        render_modules()


        def finish(receipt: Any, error: str | None) -> bool:
            current = data["module_pending"].get(identifier)
            if current is None or current["sequence"] != sequence:
                return False
            if error or not _receipt_ok(receipt or {}):
                data["module_pending"].pop(identifier, None)
                data["module_errors"][identifier] = error or _receipt_error(receipt, "Module change refused.")
                if data["alive"]:
                    render_modules()
                    request_read("modules", MODULES_DOOR, finish_modules)
            else:
                current["phase"] = "confirming"
                if data["alive"]:
                    render_modules()
                    request_read("modules", MODULES_DOOR, finish_modules)
            return False

        payload = {"enabled": requested}
        def mutate_module() -> None:
            try:
                receipt = _toggle_module(identifier, payload, prompt_pin)
                post_to_ui(finish, receipt, None)
            except Exception as error:
                post_to_ui(finish, None, str(error))

        threading.Thread(target=mutate_module, daemon=True).start()
        return True

    def agree(_button: Any, identifier: str) -> None:
        if identifier in data["agree_busy"]:
            return
        data["agree_sequence"] += 1
        sequence = data["agree_sequence"]
        data["agree_busy"][identifier] = sequence
        data["agree_messages"].pop(identifier, None)
        render_pending()
        action = "run"

        def finish(receipt: Any, error: str | None) -> bool:
            if data["agree_busy"].get(identifier) != sequence:
                return False
            data["agree_busy"].pop(identifier, None)
            if error or not _receipt_ok(receipt or {}):
                data["agree_messages"][identifier] = error or _receipt_error(receipt, "Agree request refused.")
            else:
                data["agree_messages"].pop(identifier, None)
            if data["alive"]:
                render_pending()
                request_read("interactables", INTERACTABLES_DOOR, finish_interactables)
                request_headline()
            return False

        threading.Thread(target=mutate_interactable, args=(action, identifier, finish), daemon=True).start()

    def set_silence(_button: Any, identifier: str, silenced: bool) -> None:
        if identifier in data["agree_busy"]:
            return
        data["agree_sequence"] += 1
        sequence = data["agree_sequence"]
        data["agree_busy"][identifier] = sequence
        data["agree_messages"].pop(identifier, None)
        render_pending()
        action = "silence" if silenced else "unsilence"


        def finish(receipt: Any, error: str | None) -> bool:
            if data["agree_busy"].get(identifier) != sequence:
                return False
            data["agree_busy"].pop(identifier, None)
            if error or not _receipt_ok(receipt or {}):
                data["agree_messages"][identifier] = error or _receipt_error(receipt, f"{action.capitalize()} request refused.")
            if data["alive"]:
                render_pending()
                if not error and _receipt_ok(receipt or {}):
                    request_read("interactables", INTERACTABLES_DOOR, finish_interactables)
                request_headline()
            return False

        threading.Thread(target=mutate_interactable, args=(action, identifier, finish), daemon=True).start()

    def release_update_button() -> None:
        for name in ("update_clock_source", "update_poll_source"):
            if data[name] is not None:
                GLib.source_remove(data[name])
                data[name] = None
        update_spinner.stop()
        update_button.reset_state(Gtk.AccessibleState.BUSY)
        update_button.reset_property(Gtk.AccessibleProperty.LABEL)
        data["update_busy"] = False
        render_status()

    def check_updates(button: Any) -> None:
        if not data["alive"] or data["check_busy"] or data["update_busy"]:
            return
        had_focus = button.has_focus()
        data["check_sequence"] += 1
        sequence = data["check_sequence"]
        data["check_busy"] = True
        render_update_buttons()
        show_update_message("Checking for updates…")

        def current() -> bool:
            return data["alive"] and sequence == data["check_sequence"]

        def finish(receipt: Any, error: str | None) -> bool:
            if not current():
                return False
            data["check_busy"] = False
            render_update_buttons()
            if not error and isinstance(receipt, dict) and _receipt_ok(receipt):
                show_update_message("Update check finished.", "success")
            else:
                show_update_message("Could not check for updates.", "error")
            restore_action_focus(button, had_focus)
            refresh_all()
            return False

        _background(GLib, lambda: _attended_request(CHECK_DOOR, {}, lambda: prompt_pin(current), flat=True), finish)

    def update_now(_button: Any) -> None:
        if not data["alive"] or data["update_busy"] or data["check_busy"] or not data["status_ready"]:
            return
        pressed_at = monotonic()
        data["update_sequence"] += 1
        sequence = data["update_sequence"]
        data["update_busy"] = True
        render_update_buttons()
        # Hold activation in the handler, not by taking sensitivity or focus away.
        update_button.set_child(update_spinner)
        update_button.update_property([Gtk.AccessibleProperty.LABEL], ["An update is running."])
        update_button.update_state([Gtk.AccessibleState.BUSY], [True])
        update_spinner.start()
        status_error_label.set_visible(False)
        show_update_message(f"Asking this {device} to update…")
        shelf_at_press = _shelf_version()
        before_ids: set[str] | None = None

        def current() -> bool:
            return data["alive"] and data["update_busy"] and sequence == data["update_sequence"]

        def settle(text: str, style: str = "dim-label") -> None:
            release_update_button()
            show_update_message(text, style)

        def draw_clock(elapsed: int) -> None:
            minutes, seconds = divmod(elapsed, 60)
            update_clock_label.set_text(f"{minutes:02d}:{seconds:02d}")

        def tick() -> bool:
            if not current():
                return False
            elapsed = int(monotonic() - pressed_at)
            if elapsed >= UPDATE_WATCH_SECONDS:
                data["update_clock_source"] = None
                settle("No result has come yet. History will show it.")
                return False
            draw_clock(elapsed)
            return True

        def poll_history() -> bool:
            if not current():
                return False
            data["update_poll_source"] = None
            threading.Thread(target=read_door, args=(HISTORY_DOOR, finish_poll), daemon=True).start()
            return False

        def finish_poll(receipt: Any, error: str | None) -> bool:
            nonlocal before_ids
            if not current():
                return False
            runs = _normalise_history(receipt["runs"]) if not error and _has_history(receipt) else None
            if runs is not None:
                if before_ids is None:
                    # A run already in the first good look may have ended before the request.
                    before_ids = {run["run_id"] for run in runs}
                else:
                    result = next((run for run in runs if run["run_id"] not in before_ids
                                   and run["outcome"] is not None), None)
                    if result is not None:
                        finish_run(result)
                        return False
            data["update_poll_source"] = GLib.timeout_add(UPDATE_POLL_MS, poll_history)
            return False

        def finish_run(run: dict[str, Any]) -> None:
            if run["outcome"] == "ok":
                message, style = "The update finished.", "success"
                updated = run["updated_count"]
                if updated is not None:
                    unit = "module" if updated == 1 else "modules"
                    message += f" {updated} {unit} updated."
            else:
                message, style = "The update failed.", "error"
            shelf_at_finish = _shelf_version()
            if (shelf_at_press != shelf_at_finish
                    and all(re.fullmatch(r"sha-[0-9a-fA-F]{40}", version)
                            for version in (shelf_at_press, shelf_at_finish))):
                message += "\nRestart Settings to use the new version."
            settle(message, style)
            refresh_all()

        def finish_request(receipt: Any, error: str | None, no_answer: bool) -> bool:
            if not current():
                return False
            state = receipt.get("state") if isinstance(receipt, dict) else None
            if no_answer:
                settle(f"This {device} did not answer. The update may not have started.")
            elif state == "busy" or (state != "failed" and _receipt_ok(receipt or {})):
                message = "An update is already running." if state == "busy" else "An update is running."
                draw_clock(int(monotonic() - pressed_at))
                show_update_message(message, running=True)
                data["update_clock_source"] = GLib.timeout_add(1_000, tick)
                data["update_poll_source"] = GLib.timeout_add(UPDATE_POLL_MS, poll_history)
            else:
                fallback = "Update request refused."
                refusal = error or _receipt_error(receipt, fallback)
                if re.search(r"caduceus|harmonia|agathodaimon|sbin|!", refusal, re.IGNORECASE):
                    refusal = fallback
                settle(refusal, "error")
            return False

        def send_update() -> None:
            if not current():
                return
            try:
                receipt = _update_now(lambda: prompt_pin(current))
            except Exception as error:
                no_answer = (not isinstance(error, _HTTPRefusal)
                             and isinstance(error.__cause__, (OSError, HTTPException)))
                post_to_ui(finish_request, None, str(error), no_answer)
            else:
                post_to_ui(finish_request, receipt, None, False)

        def finish_baseline(receipt: Any, error: str | None) -> bool:
            nonlocal before_ids
            if not current():
                return False
            runs = _normalise_history(receipt["runs"]) if not error and _has_history(receipt) else None
            if runs is not None:
                before_ids = {run["run_id"] for run in runs}
            threading.Thread(target=send_update, daemon=True).start()
            return False

        threading.Thread(target=read_door, args=(HISTORY_DOOR, finish_baseline), daemon=True).start()

    def open_dialog(_button: Any, dialog: Any) -> None:
        if dialog.get_parent() is None:
            dialog.present(stack)

    def open_modules(_button: Any) -> None:
        if data["alive"] and modules_dialog.get_parent() is None:
            modules_dialog.present(stack)
            request_read("modules", MODULES_DOOR, finish_modules)
            request_safe_mode()

    def open_history(_button: Any) -> None:
        if data["alive"] and history_dialog.get_parent() is None:
            history_views.set_visible_child_name("recent")
            history_dialog.present(stack)
            request_read("history", HISTORY_DOOR, finish_history)

    def show_updates(_row: Any) -> None:
        button = data["max_buttons"].get(data["max_id"])
        data["max_id"] = None
        data["max_rendered"] = None
        stack.set_visible_child_name("updates")
        if button is not None:
            button.grab_focus()

    def on_key(_controller: Any, keyval: int, _keycode: int, _state: Any) -> bool:
        if keyval == Gdk.KEY_Escape and stack.get_visible_child_name() == "diff":
            show_updates(None)
            return True
        if stack.get_visible_child_name() == "updates" and keyval in (Gdk.KEY_Tab, Gdk.KEY_ISO_Left_Tab):
            blocked = (Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK |
                       Gdk.ModifierType.SUPER_MASK | Gdk.ModifierType.META_MASK |
                       Gdk.ModifierType.HYPER_MASK)
            if _state & blocked:
                return False
            root = stack.get_root()
            focus = root.get_focus() if root is not None else None
            targets = [*outcome_buttons, update_button, check_button, timer_switch, schedule_row,
                       safe_info, safe_mode_switch, *data["action_focus"], modules_button,
                       history_button, silenced_button]
            targets = [widget for widget in targets if widget.get_mapped()
                       and widget.get_focusable() and widget.is_sensitive()]
            current = focus
            while current is not None and current not in targets:
                current = current.get_parent()
            if current is not None:
                index = targets.index(current)
                reverse = keyval == Gdk.KEY_ISO_Left_Tab or bool(_state & Gdk.ModifierType.SHIFT_MASK)
                next_index = index - 1 if reverse else index + 1
                if 0 <= next_index < len(targets):
                    return bool(targets[next_index].grab_focus())
        return False

    for widget in (stack,):
        key_controller = Gtk.EventControllerKey.new()
        key_controller.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        key_controller.connect("key-pressed", on_key)
        widget.add_controller(key_controller)

    def on_unmap(widget: Any) -> None:
        if not data["alive"]:
            return
        data["alive"] = False
        Gtk.StyleContext.remove_provider_for_display(widget.get_display(), breaker_style)
        data["check_sequence"] += 1
        data["update_sequence"] += 1
        if data["check_busy"]:
            data["check_busy"] = False
            render_update_buttons()
            show_update_message("")
        if data["update_busy"]:
            release_update_button()
            show_update_message("")
        dialog = active_dialog.get("dialog")
        if dialog is not None:
            dialog.close()
        for popup in (comparison_dialog, modules_dialog, history_dialog, silenced_dialog, schedule_dialog):
            if popup.get_parent() is not None:
                popup.force_close()
        if data["refresh_source"] is not None:
            GLib.source_remove(data["refresh_source"])
            data["refresh_source"] = None
        for name in reads:
            reads[name] += 1
        data["schedule_busy"] = False
        data["ledger_busy"] = False
        schedule_save.set_sensitive(True)
        schedule_cancel.set_sensitive(True)
        schedule_dialog.set_can_close(True)

    def periodic_refresh() -> bool:
        if not data["alive"]:
            data["refresh_source"] = None
            return False
        # Dialog data is read at entry and on explicit actions, not on the status timer.
        refresh_status()
        return True

    def on_map(widget: Any) -> None:
        data["alive"] = True
        Gtk.StyleContext.add_provider_for_display(widget.get_display(), breaker_style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if data["refresh_source"] is None:
            data["refresh_source"] = GLib.timeout_add_seconds(30, periodic_refresh)
        refresh_all()

    timer_switch.connect("state-set", toggle_timer)
    safe_mode_handler = safe_mode_switch.connect("state-set", toggle_safe_mode, "harmonia")
    modules_safe_handler = modules_safe_switch.connect("state-set", toggle_safe_mode, "harmonia")
    check_button.connect("clicked", check_updates)
    update_button.connect("clicked", update_now)
    modules_button.connect("activated", open_modules)
    history_button.connect("activated", open_history)
    for button in outcome_buttons:
        button.connect("clicked", open_history)
    history_filter_handler = history_filter.connect("notify::selected", lambda *_args: render_history())
    silenced_button.connect("activated", open_dialog, silenced_dialog)
    schedule_row.connect("activated", open_schedule)
    for widget, signal in ((preset_picker, "notify::selected"), (weekday_picker, "notify::selected"),
                           (day_picker, "value-changed"), (hour_picker, "value-changed"),
                           (minute_picker, "value-changed")):
        widget.connect(signal, schedule_changed)
    schedule_cancel.connect("clicked", lambda _button: schedule_dialog.close())
    schedule_save.connect("clicked", save_schedule)
    def history_view_changed(*_args: Any) -> None:
        if history_views.get_visible_child_name() == "ledger":
            request_ledger(0)
        else:
            reads["ledger"] += 1
            data["ledger_busy"] = False
    history_views.connect("notify::visible-child-name", history_view_changed)
    ledger_previous.connect("clicked", lambda _button: request_ledger(max(0, data["ledger_offset"] - 20)))
    ledger_next.connect("clicked", lambda _button: request_ledger(data["ledger_offset"] + 20))
    ledger_refresh.connect("clicked", lambda _button: request_ledger(data["ledger_offset"]))
    stack.connect("map", on_map)
    stack.connect("unmap", on_unmap)

    render_status()
    render_timer()
    render_safe_modes()
    render_modules()
    render_pending()
    render_history()
    refresh_all()
    return stack
