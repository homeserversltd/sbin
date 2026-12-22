"""Shared helpers for appliance settings plugs."""
from __future__ import annotations

import configparser
import json
import math
import os
import subprocess
import threading
import urllib.error
import urllib.request
import uuid
from http.client import HTTPException
from pathlib import Path
from typing import Any, Callable

from agathodaimon._nidus.run import run as nidus_run

def _caduceus_url() -> str:
    configured = os.environ.get("CADUCEUS_URL")
    if configured:
        return configured.rstrip("/")
    try:
        from agathodaimon._load_trace import _caduceus_base_url
        return _caduceus_base_url()
    except (OSError, ValueError, KeyError, TypeError):
        return "http://127.0.0.1:3014"


CADUCEUS_URL = _caduceus_url()


def _read(path: str) -> str:
    try:
        return Path(os.path.expanduser(path)).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _ini(path: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read(os.path.expanduser(path), encoding="utf-8")
    except (OSError, configparser.Error, UnicodeError, ValueError):
        pass
    return parser


def _json(path: str) -> dict[str, Any]:
    try:
        value = json.loads(_read(path))
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _command(*args: str) -> str:
    try:
        result = nidus_run(args, timeout=3)
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    return result.stdout.strip()


def _row(Adw: Any, title: str, subtitle: str = "") -> Any:
    return Adw.ActionRow(title=title, subtitle=subtitle)


def _missing(Adw: Any, group: Any) -> None:
    group.add(_row(Adw, "not configured"))


def _page(Adw: Any, plug: dict[str, Any]) -> Any:
    return Adw.PreferencesPage(title=plug["title"], icon_name=plug["icon"])


def _group(Adw: Any, page: Any, title: str) -> Any:
    group = Adw.PreferencesGroup(title=title)
    page.add(group)
    return group


def _disabled(Gtk: Any, Adw: Any, group: Any, title: str) -> None:
    """Retain the read-only plug fallback for panes without an admitted door."""
    row = Adw.ActionRow(title=title, subtitle="Awaiting Caduceus door")
    control = Gtk.Entry()
    control.set_editable(False)
    control.set_sensitive(False)
    control.set_placeholder_text("Unavailable")
    row.add_suffix(control)
    row.set_sensitive(False)
    group.add(row)


def _staff_envelope(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        'schema': 'caduceus.staff.v1',
        'intent_id': f'agathodaimon-gui-{uuid.uuid4()}',
        'transition': path,
        'target': 'dark',
    }
    if payload is not None:
        envelope['payload'] = payload
    return envelope


class _HTTPRefusal(RuntimeError):
    """The door returned a 4xx without a usable refusal receipt."""


def _request(path: str, method: str = 'GET', payload: dict[str, Any] | None = None,
             *, headers: dict[str, str] | None = None) -> dict[str, Any]:
    from ._attendance import GATE

    refused = None
    try:
        data = json.dumps(_staff_envelope(path, payload)).encode('utf-8')
        request_headers = {'Content-Type': 'application/json', **GATE.headers(), **(headers or {})}
        request = urllib.request.Request(CADUCEUS_URL + path, data=data, headers=request_headers, method=method)
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=30) as response:
                raw = response.read(256 * 1024)
        except urllib.error.HTTPError as error:
            if 400 <= error.code < 500:
                refused = f'Caduceus refused with HTTP {error.code}'
            with error:
                raw = error.read(256 * 1024)
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError('Caduceus returned an unreadable receipt') from error
        if not isinstance(value, dict):
            raise RuntimeError('Caduceus returned an invalid receipt')
        if refused is not None and (_receipt_ok(value) or not _refusal_signal(value)):
            raise RuntimeError(refused)
        return value
    except Exception as error:
        if refused is not None:
            raise _HTTPRefusal(refused) from error
        if isinstance(error, (OSError, HTTPException)):
            raise RuntimeError('Caduceus is unavailable') from error
        if isinstance(error, RuntimeError):
            raise
        raise RuntimeError('Caduceus request failed') from error


def _direct_request(path: str, method: str = "GET", payload: dict[str, Any] | None = None,
                    timeout: int = 30) -> dict[str, Any]:
    """Call a native Caduceus door without a staff envelope."""
    from ._attendance import GATE

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {**GATE.headers(), **({"Content-Type": "application/json"} if data is not None else {})}
    request = urllib.request.Request(CADUCEUS_URL + path, data=data, headers=headers, method=method)
    try:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(256 * 1024)
        except urllib.error.HTTPError as error:
            if method == "GET":
                raise RuntimeError("Caduceus read refused") from error
            raw = error.read(256 * 1024)
        value = json.loads(raw)
    except (OSError, urllib.error.URLError, ValueError, UnicodeDecodeError) as error:
        raise RuntimeError("Caduceus is unavailable or returned an unreadable response") from error
    if not isinstance(value, dict):
        raise RuntimeError("Caduceus returned an invalid response")
    return value


def _read_gate_status(timeout: int = 30) -> dict[str, Any]:
    """Prefer the named status door, preserving the old read on failure."""
    try:
        gate = _direct_request(
            "/api/v1/appliance/exousia-attendance/status-vault-unlock-and-pin-required-in-one-read",
            method="POST", timeout=timeout,
        )
        if (isinstance(gate, dict) and gate.get("ok") is True
                and isinstance(gate.get("vault"), dict)
                and isinstance(gate["vault"].get("unlock_required"), bool)
                and isinstance(gate.get("pin"), dict)
                and isinstance(gate["pin"].get("pin_required"), bool)):
            return gate
    except RuntimeError:
        pass
    return _direct_request("/api/v1/access/gate", timeout=timeout)


_DOOR_LIST = "/api/v1/appliance/caduceus-doors/read-the-door-route-list-of-the-active-profile"
_SETTINGS_TIMEOUTS = {"display": 180}


def _settings_request(path: str, payload: dict[str, Any], timeout: float = 30) -> dict[str, Any]:
    """Ask a named door with its fields, retaining HTTP refusal semantics."""
    from ._attendance import GATE

    refused = None
    try:
        data = json.dumps(payload).encode('utf-8')
        request_headers = {'Content-Type': 'application/json', **GATE.headers()}
        request = urllib.request.Request(CADUCEUS_URL + path, data=data, headers=request_headers, method='POST')
        status = 200
        refusal_header = ''
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=timeout) as response:
                status = response.status
                refusal_header = response.headers.get('x-caduceus-refusal', '')
                raw = response.read(256 * 1024)
        except urllib.error.HTTPError as error:
            status = error.code
            refusal_header = error.headers.get('x-caduceus-refusal', '') if error.headers else ''
            if 400 <= status < 500:
                refused = f'Caduceus refused with HTTP {status}'
            with error:
                raw = error.read(256 * 1024)
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError('Caduceus returned an unreadable receipt') from error
        if not isinstance(value, dict):
            raise RuntimeError('Caduceus returned an invalid receipt')
        if not 200 <= status < 300 and value.get('ok') is True:
            word = refusal_header or value.get('doorSignal') or ''
            raise _HTTPRefusal(f'Caduceus refused with HTTP {status}: {word}')
        if refused is not None and (_receipt_ok(value) or not _refusal_signal(value)):
            raise RuntimeError(refused)
        return value
    except _HTTPRefusal:
        raise
    except Exception as error:
        if refused is not None:
            raise _HTTPRefusal(refused) from error
        if isinstance(error, (OSError, HTTPException)):
            raise RuntimeError('Caduceus is unavailable') from error
        if isinstance(error, RuntimeError):
            raise
        raise RuntimeError('Caduceus request failed') from error


def _read_settings(family: str, required_route: str | None = None) -> dict[str, Any]:
    path = f'/api/v1/settings/{family}'
    if required_route is not None:
        try:
            doors = _settings_request(_DOOR_LIST, {})
        except RuntimeError as error:
            raise RuntimeError(f'missing door: {required_route} (discovery failed: {error})') from error
        routes = doors.get('routes')
        if not isinstance(routes, list) or required_route not in routes:
            raise RuntimeError(f'missing door: {required_route}')
    return _settings_request(f'{path}/read', {}, timeout=_SETTINGS_TIMEOUTS.get(family, 30))


def _write_settings(family: str, field: str, value: Any, door: str | None = None,
                    mutation_method: str = 'PATCH', *, action: bool = False) -> dict[str, Any]:
    path = f'/api/v1/settings/{family}'
    return _settings_request(door if door is not None else f'{path}/set',
                             {} if door is not None and action else {field: value},
                             timeout=_SETTINGS_TIMEOUTS.get(family, 30))


def _signal(receipt: dict[str, Any]) -> str:
    value = receipt.get("firstMissingSignal", receipt.get("first_missing_signal", ""))
    return value if isinstance(value, str) and value != "none" else ""


# A door verdict rides beside the stop's receipt.
def _refusal_signal(receipt: dict[str, Any]) -> str:
    value = receipt.get("doorSignal")
    return value if isinstance(value, str) and value and value != "none" else _signal(receipt)


def _receipt_ok(receipt: dict[str, Any]) -> bool:
    return receipt.get("ok") is True and receipt.get("doorSignal", "none") == "none"

def _bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _number(value: Any, fallback: float = 0.0) -> float:
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return fallback


def _background(GLib: Any, work: Any, finish: Any) -> None:
    """Give the GTK thread one completion even when the worker cannot start."""
    def run() -> None:
        result, signal = None, "settings-request-failed"
        try:
            result, signal = work(), None
        except RuntimeError as error:
            signal = str(error) or signal
        except Exception:
            pass
        finally:
            GLib.idle_add(finish, result, signal)

    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception:
        # Queue this too: a slider records its in-flight state after dispatch.
        GLib.idle_add(finish, None, "settings-worker-start-failed")


def _inside(widget: Any, ancestor: Any) -> bool:
    return widget is not None and (widget == ancestor or widget.is_ancestor(ancestor))


def _focus(widget: Any) -> Any:
    root = widget.get_root()
    return root.get_focus() if root is not None else None


def _move_setting_row(box: Any, step: Any, count: int, extend: bool, modify: bool,
                      Gtk: Any, Adw: Any, GObject: Any) -> None:
    if step != Gtk.MovementStep.DISPLAY_LINES or count not in (-1, 1) or extend or modify:
        return
    row = _focus(box)
    while row is not None and row.get_parent() != box:
        if isinstance(row, Gtk.Popover):
            return
        row = row.get_parent()
    if not isinstance(row, Gtk.ListBoxRow):
        return

    def advance(widget: Any) -> Any:
        return widget.get_next_sibling() if count > 0 else widget.get_prev_sibling()

    def focus_usable(candidate: Any) -> bool:
        while candidate is not None:
            if (isinstance(candidate, Gtk.ListBoxRow) and candidate.get_mapped()
                    and candidate.get_focusable() and candidate.is_sensitive()
                    and not getattr(candidate, "_settings_status_line", False)
                    and candidate.grab_focus()):
                return True
            candidate = advance(candidate)
        return False

    # The list cursor can trail focus in a help button or status line.
    GObject.signal_stop_emission_by_name(box, "move-cursor")
    if focus_usable(advance(row)):
        return

    # Follow the PreferencesPage's group order, not the current row's Tab
    # order (which could reenter its help button or land on an inert row).
    group = box.get_ancestor(Adw.PreferencesGroup)
    while group is not None and (group := advance(group)) is not None:
        if isinstance(group, Adw.PreferencesGroup) and group.get_mapped():
            sibling_box = next(_children_of_type(group, Gtk.ListBox), None)
            if sibling_box is not None:
                edge = sibling_box.get_first_child() if count > 0 else sibling_box.get_last_child()
                if focus_usable(edge):
                    return
    box.error_bell()


def _connect_row_navigation(row: Any, Gtk: Any, Adw: Any, GObject: Any) -> None:
    listbox = row.get_parent()
    if isinstance(listbox, Gtk.ListBox):
        listbox.connect("move-cursor", _move_setting_row, Gtk, Adw, GObject)


def _children_of_type(widget: Any, kind: Any) -> Any:
    child = widget.get_first_child()
    while child is not None:
        if isinstance(child, kind):
            yield child
        yield from _children_of_type(child, kind)
        child = child.get_next_sibling()


def _spin_keyboard(Gtk: Any, Gdk: Any, row: Any) -> Callable[[bool], None]:
    """Keep the spin row's native focus stop; Enter grants editing at that stop."""
    spin = row.get_delegate()
    text = spin.get_delegate()
    editing = locked = False
    row.set_editable(False)

    def set_editing(active: bool) -> None:
        nonlocal editing
        editing = active
        row.set_editable(editing and not locked)
        if editing:
            # Use Adwaita's stock accent even after a step clears selection.
            text.add_css_class("accent")
        else:
            text.remove_css_class("accent")
            row.select_region(0, 0)

    def lock_editing(busy: bool) -> None:
        nonlocal locked
        locked = busy
        row.set_editable(editing and not locked)

    def leave(_controller: Any) -> None:
        if row.get_editable():
            spin.update()  # Settle typed text the same way as a native focus-out.
        set_editing(False)

    def press(keys: Any, key: int, _code: int, mods: Any) -> bool:
        if not editing and key in (Gdk.KEY_Up, Gdk.KEY_Down, Gdk.KEY_KP_Up, Gdk.KEY_KP_Down):
            # Run the ListBox binding (move-cursor), not the spin binding.
            box = row.get_parent()
            return isinstance(box, Gtk.ListBox) and keys.forward(box)
        if mods & (Gdk.ModifierType.SHIFT_MASK | Gdk.ModifierType.CONTROL_MASK |
                   Gdk.ModifierType.ALT_MASK | Gdk.ModifierType.SUPER_MASK |
                   Gdk.ModifierType.META_MASK | Gdk.ModifierType.HYPER_MASK):
            return False
        if key in (Gdk.KEY_Return, Gdk.KEY_KP_Enter, Gdk.KEY_ISO_Enter):
            if editing:
                leave(keys)
            elif not locked:
                set_editing(True)
                row.select_region(0, -1)
        elif key == Gdk.KEY_Escape and editing:
            spin.set_value(spin.get_value())  # Redraw the settled value, not the draft.
            set_editing(False)
        else:
            return False
        return True

    keys = Gtk.EventControllerKey.new()
    keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    keys.connect("key-pressed", press)
    spin.add_controller(keys)

    focus = Gtk.EventControllerFocus.new()
    focus.connect("leave", leave)
    spin.add_controller(focus)
    # A direct click on the number or its +/- controls still works natively.
    click = Gtk.GestureClick.new()
    click.set_button(0)
    click.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    click.connect("pressed", lambda *_args: set_editing(True) if not locked else None)
    spin.add_controller(click)
    return lock_editing


def _combo_search(Gtk: Any, Gdk: Any, row: Any) -> None:
    if not hasattr(row, "set_enable_search"):
        return
    row.set_expression(Gtk.PropertyExpression.new(Gtk.StringObject.__gtype__, None, "string"))
    if hasattr(row, "set_search_match_mode"):
        row.set_search_match_mode(Gtk.StringFilterMatchMode.SUBSTRING)
    # Use the stock list, its selection and its activation path. GTK's string
    # filter ignores case (and defaults to substring before Adwaita 1.6).
    # The info button also owns a popover, but it has neither of these.
    for popover in _children_of_type(row, Gtk.Popover):
        search = next(_children_of_type(popover, Gtk.SearchEntry), None)
        results = next(_children_of_type(popover, Gtk.ListView), None)
        if search is not None and results is not None:
            break
    else:
        return

    def enter(entry: Any) -> None:
        entry.emit("search-changed")  # Apply even the last, still debounced key.
        selection = results.get_model()
        if selection is not None and selection.get_selected_item() is not None:
            results.emit("activate", selection.get_selected())

    def escape(_keys: Any, key: int, _code: int, _mods: Any) -> bool:
        if key != Gdk.KEY_Escape or not row.get_enable_search():
            return False
        if search.get_text():
            search.set_text("")
            search.emit("search-changed")
            search.grab_focus()
        else:
            popover.popdown()
        return True

    keys = Gtk.EventControllerKey.new()
    keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    keys.connect("key-pressed", escape)
    popover.add_controller(keys)
    popover.connect("map", lambda _popover: search.grab_focus() if row.get_enable_search() else None)
    search.connect("activate", enter)


def add_manager_row(page: Any, title: str, button_text: str, program: str, *,
                    resting_sentence: str = "", refusal_sentences: dict[str, str] | None = None) -> Any:
    """Toggle a native app and show the outcome on the row that asked."""
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, GObject, Gtk

    group = Adw.PreferencesGroup()
    page.add(group)
    row = Adw.ActionRow(title=title, subtitle="Checking if this app can be opened…")
    button = Gtk.Button(label=button_text, valign=Gtk.Align.CENTER)
    button.set_sensitive(False)
    row.add_suffix(button)
    group.add(row)
    _connect_row_navigation(row, Gtk, Adw, GObject)

    def find_subtitle(widget: Any) -> Any:
        for child in widget:
            if isinstance(child, Gtk.Label) and child.has_css_class("subtitle"):
                return child
            found = find_subtitle(child)
            if found is not None:
                return found
        return None

    subtitle_label = find_subtitle(row)
    refusal_sentences = refusal_sentences or {}
    running = busy = False
    outcome_timer = 0

    def set_message(message: str, signal: str = "") -> None:
        subtitle = GLib.markup_escape_text(message)
        if signal:
            # Keep the sentence at the normal subtitle size; only the signal is smaller.
            subtitle += "\n<small>" + GLib.markup_escape_text(signal) + "</small>"
        row.set_subtitle(subtitle)
        if subtitle_label is not None:
            subtitle_label.set_selectable(bool(signal))

    def checked(receipt: dict[str, Any] | None, error: str | None) -> bool:
        routes = receipt.get("routes") if receipt is not None else None
        enabled = isinstance(routes, list) and "/api/v1/face/app" in routes
        if error is not None:
            message = "Couldn't check whether this app can be opened."
        else:
            message = resting_sentence if enabled else "This app can't be opened from Settings on this device."
        set_message(message)
        row.set_sensitive(enabled)
        button.set_sensitive(enabled)
        return False

    def clear_outcome() -> bool:
        nonlocal outcome_timer
        outcome_timer = 0
        set_message(resting_sentence)
        return False

    def finished(receipt: dict[str, Any] | None, _error: str | None) -> bool:
        nonlocal running, busy, outcome_timer
        busy = False
        if receipt is not None and not _receipt_ok(receipt):
            signal = _refusal_signal(receipt)
            set_message(refusal_sentences.get(signal, "Couldn't open or close this app."), signal)
        elif receipt is not None and isinstance(reported := receipt.get("running"), bool):
            running = reported
            set_message("Opened" if running else "Closed")
            outcome_timer = GLib.timeout_add(3000, clear_outcome)
        else:
            set_message("Couldn't tell whether this app opened or closed.")
        return False

    def toggle() -> dict[str, Any]:
        return _direct_request("/api/v1/face/app", "POST", {"id": program, "action": "toggle"})

    def on_click(_button: Any) -> None:
        nonlocal busy, outcome_timer
        if busy or not button.is_sensitive():
            return
        if outcome_timer:
            GLib.source_remove(outcome_timer)
            outcome_timer = 0
        busy = True
        # There is no read of the app's running state before the first press.
        set_message("Closing…" if running else "Opening…")
        _background(GLib, toggle, finished)

    button.connect("clicked", on_click)
    _background(GLib, lambda: _settings_request(_DOOR_LIST, {}), checked)
    return group


_SWAY_ONLY_SIGNALS = {"sway-session-unavailable", "unsupported:sway-session-unavailable"}
_SWAY_ONLY_REASON = "Changes apply on Sway machines"
_SLIDER_WRITE_INTERVAL_US = 300_000
_SLIDER_SETTLE_MS = 150
_LOST_REPLY_RECHECK_MS = 2000
_UNCONFIRMED = "Couldn't confirm this change."


class _LiveSlider:
    """Coalesce GTK motion into serial writes; read back once the hand is idle."""

    def __init__(self, Gtk: Any, Gdk: Any, GLib: Any, spec: dict[str, Any], send: Any, refresh: Any):
        self.glib = GLib
        self.send = send
        self.refresh = refresh
        self.digits = int(spec.get("digits", 0))
        lower, upper = float(spec["minimum"]), float(spec["maximum"])
        step = float(spec.get("step", 1))
        page = float(spec.get("page", step * 10))
        self.scale = scale = Gtk.Scale.new(Gtk.Orientation.HORIZONTAL, Gtk.Adjustment(
            value=lower, lower=lower, upper=upper, step_increment=step, page_increment=page,
        ))
        scale.set_hexpand(True)
        scale.set_valign(Gtk.Align.CENTER)
        scale.set_size_request(280, -1)
        scale.set_focusable(True)
        scale.set_digits(self.digits)
        scale.set_draw_value(True)
        scale.update_property([Gtk.AccessibleProperty.LABEL], [spec["title"]])
        marks = []
        for item in spec.get("marks", ()):
            value, label = (item["value"], item.get("label")) if isinstance(item, dict) else (item, None)
            scale.add_mark(value, Gtk.PositionType.BOTTOM, GLib.markup_escape_text(label) if label else None)
            marks.append(value)
        self.snap_marks = marks if spec.get("snap") else []

        self.dragging = self.drag_changed = False
        self.held_keys: set[int] = set()
        self.pending = self.in_flight = self.readback_pending = False
        self.wait_for_release = False
        self.send_source = self.settle_source = self.last_send = 0

        # Observe the pointer stream without claiming Gtk.Range's native drag gesture.
        pointer = Gtk.EventControllerLegacy.new()
        pointer.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        pointer.connect("event", self._pointer_event, Gdk)
        scale.add_controller(pointer)

        keys = Gtk.EventControllerKey.new()
        keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        moves = {getattr(Gdk, "KEY_" + prefix + key): (delta, snap_move) for prefix in ("", "KP_")
                 for key, delta, snap_move in (("Left", -step, "previous"), ("Right", step, "next"),
                                               ("Up", step, "next"), ("Down", -step, "previous"),
                                               ("Page_Up", page, "last"), ("Page_Down", -page, "first"))}
        keys.connect("key-pressed", self._key_pressed, moves)
        keys.connect("key-released", self._key_released)
        focus = Gtk.EventControllerFocus.new()

        def focus_in(_focus: Any) -> None:
            # The shell captures Page Up/Down for scrolling. Take them only while
            # this scale owns focus, before the shell's window controller.
            root = scale.get_root()
            if isinstance(root, Gtk.Window) and keys.get_widget() is None:
                root.add_controller(keys)

        def focus_out(_widget: Any) -> None:
            root = keys.get_widget()
            if root is not None:
                root.remove_controller(keys)
            self.held_keys.clear()
            self._advance()

        def unmapped(widget: Any) -> None:
            self.dragging = self.drag_changed = False
            focus_out(widget)

        focus.connect("enter", focus_in)
        focus.connect("leave", focus_out)
        scale.add_controller(focus)
        scale.connect("unmap", unmapped)

    @property
    def held(self) -> bool:
        return self.dragging or bool(self.held_keys)

    @property
    def protected(self) -> bool:
        return self.held or self.pending or self.in_flight or bool(self.settle_source)

    def wire_value(self, value: float) -> int | float:
        return round(value, self.digits) if self.digits else round(value)

    def moved(self) -> None:
        self.pending = True
        self.drag_changed |= self.dragging
        if not self.held:
            if self.settle_source:
                self.glib.source_remove(self.settle_source)
            self.settle_source = self.glib.timeout_add(_SLIDER_SETTLE_MS, self._settled)
        self._advance()

    def _settled(self) -> bool:
        self.settle_source = 0
        self._advance()
        return False

    def _advance(self) -> None:
        if (self.pending and not self.in_flight and not self.send_source
                and not (self.wait_for_release and self.held)):
            until = self.last_send + _SLIDER_WRITE_INTERVAL_US - self.glib.get_monotonic_time()
            delay = max(0, (until + 999) // 1000)
            self.send_source = self.glib.timeout_add(delay, self._flush)
        if self.readback_pending and not self.protected:
            self.readback_pending = False
            self.refresh()

    def _flush(self) -> bool:
        self.send_source = 0
        if self.wait_for_release and self.held:
            return False
        self.pending = self.wait_for_release = False
        if self.scale.is_sensitive() and self.send(self.wire_value(self.scale.get_value())):
            self.last_send = self.glib.get_monotonic_time()
            self.in_flight = True
        self._advance()
        return False

    def complete(self, ok: bool) -> None:
        self.in_flight = False
        if ok:
            self.readback_pending = True
            self._advance()
        else:
            self.discard()

    def reconciled(self, send_pending: bool) -> None:
        self.in_flight = False
        # Only a follow-up to a lost reply waits for the hand to let go.
        self.pending = self.wait_for_release = send_pending
        self._advance()

    def discard(self) -> None:
        if self.send_source:
            self.glib.source_remove(self.send_source)
        if self.settle_source:
            self.glib.source_remove(self.settle_source)
        self.send_source = self.settle_source = 0
        self.pending = self.readback_pending = self.drag_changed = self.wait_for_release = False

    def _pointer_event(self, controller: Any, event: Any, Gdk: Any) -> bool:
        # PyGObject 3.50 can marshal the signal argument as None. The
        # controller exposes the concrete Gdk event during dispatch.
        if event is None:
            event = controller.get_current_event()
        if event is None:
            return False
        event_type = event.get_event_type()
        if not self.dragging and event_type in (Gdk.EventType.BUTTON_PRESS, Gdk.EventType.TOUCH_BEGIN):
            self.dragging, self.drag_changed = True, False
        elif event_type in (Gdk.EventType.BUTTON_RELEASE, Gdk.EventType.TOUCH_END, Gdk.EventType.TOUCH_CANCEL,
                            Gdk.EventType.GRAB_BROKEN) and self.dragging:
            self.dragging = False
            released = event_type in (Gdk.EventType.BUTTON_RELEASE, Gdk.EventType.TOUCH_END)
            if released and self.drag_changed and self.snap_marks and self.scale.is_sensitive():
                value = self.scale.get_value()
                self.scale.set_value(min(self.snap_marks, key=lambda mark: abs(mark - value)))
            self.drag_changed = False
            self._advance()
        return False

    def _key_pressed(self, controller: Any, keyval: int, keycode: int, _mods: Any,
                     moves: dict[int, tuple[float, str]]) -> bool:
        root = controller.get_widget()
        if keyval not in moves or root is None or root.get_focus() is not self.scale or not self.scale.is_sensitive():
            return False
        self.held_keys.add(keycode)
        value = self.scale.get_value()
        delta, snap_move = moves[keyval]
        if not self.snap_marks:
            value = self.wire_value(value + delta)
        elif snap_move == "previous":
            value = max((mark for mark in self.snap_marks if mark < value), default=value)
        elif snap_move == "next":
            value = min((mark for mark in self.snap_marks if mark > value), default=value)
        elif snap_move == "first":
            value = min(self.snap_marks)
        else:
            value = max(self.snap_marks)
        self.scale.set_value(value)
        return True

    def _key_released(self, _controller: Any, _keyval: int, keycode: int, _mods: Any) -> None:
        if keycode in self.held_keys:
            self.held_keys.remove(keycode)
            self._advance()


def build_settings_widget(plug: dict[str, Any], family: str, group_title: str, specs: list[dict[str, Any]], *, required_route: str | None = None, mutation_method: str = "PATCH", page: Any = None, on_read: Callable[[dict[str, Any]], None] | None = None, advanced_title: str = "Advanced", advanced_subtitle: str = "", group_description: Callable[[dict[str, Any]], str] | None = None) -> Any:
    """Build one receipt-backed settings pane over its admitted Caduceus door."""
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, GLib, GObject, Gtk

    if page is None:
        page = _page(Adw, plug)
    group = _group(Adw, page, group_title)

    state: dict[str, Any] = {"hydrating": False, "hydrated": False, "read_generation": 0, "values": {}, "status": {}}
    rows: dict[str, Any] = {}
    status_rows: dict[str, Any] = {}
    unavailable_rows: dict[str, Any] = {}
    absent_reasons: dict[str, str] = {}
    hidden_absent_fields = {spec["field"] for spec in specs if spec.get("hide_absent") is True}
    advanced_fields = {spec["field"] for spec in specs if spec.get("advanced")}
    advanced_expander = Adw.ExpanderRow(title=GLib.markup_escape_text(advanced_title),
                                       subtitle=GLib.markup_escape_text(advanced_subtitle),
                                       expanded=False) if advanced_fields else None
    status_generation: dict[str, int] = {}
    getters: dict[str, Any] = {}
    setters: dict[str, Any] = {}
    static_signals: dict[str, str] = {}
    readonly_signals: dict[str, str] = {}
    sliders: dict[str, _LiveSlider] = {}
    spin_locks: dict[str, Callable[[bool], None]] = {}
    action_buttons: dict[str, Any] = {}
    choices: dict[str, dict[str, Any]] = {}
    programs: dict[str, dict[str, Any]] = {}
    more = object()
    program_specs = {spec["field"]: spec for spec in specs if spec.get("kind") == "program"}
    reset_queue: list[str] = []
    reset_group = reset_row = None
    pending: dict[str, Any] = {}
    awaiting_read: set[str] = set()
    slider_reads: set[str] = set()
    lost_replies: dict[str, tuple[Any, str]] = {}
    late_reads: set[str] = set()
    returned_fields: set[str] = set()
    help_fields = {spec["field"] for spec in specs
                   if isinstance(spec.get("info"), str) and spec["info"].strip()}
    read_focus_field: str | None = None
    numeric_choices = {spec["field"] for spec in specs
                       if spec.get("kind") == "choice" and spec.get("number") is True}

    read_error = Adw.ActionRow(title="Couldn't read these settings", focusable=True, selectable=False)
    read_error.set_visible(False)
    group.add(read_error)

    def selectable_subtitle(widget: Any) -> None:
        child = widget.get_first_child()
        while child is not None:
            if isinstance(child, Gtk.Label) and child.has_css_class("subtitle"):
                child.set_selectable(True)
                child.add_css_class("dim-label")
            selectable_subtitle(child)
            child = child.get_next_sibling()

    def show_status(field: str, message: str = "", signal: str = "") -> None:
        status = status_rows[field]
        visible = bool(message) and (rows[field].get_visible() or unavailable_rows[field].get_visible())
        if not visible and _inside(_focus(group), status):
            focus_field(field, allow_status=False)
        status.set_title(message)
        status.set_subtitle(GLib.markup_escape_text(signal))
        status.set_visible(visible)
        if signal:
            selectable_subtitle(status)

    def show_readonly(field: str, signal: str) -> None:
        state["status"].pop(field, None)
        if signal in _SWAY_ONLY_SIGNALS:
            show_status(field, _SWAY_ONLY_REASON)
        else:
            show_status(field, "Can't be changed from Settings yet", signal)

    def set_labels_sensitive(row: Any, enabled: bool) -> None:
        # A parent made insensitive disables its help button too. Disable
        # the native setting labels separately where help is still useful.
        for label in _children_of_type(row, Gtk.Label):
            if label.has_css_class("title") or label.has_css_class("subtitle"):
                label.set_sensitive(enabled)

    def set_control_sensitive(field: str, enabled: bool) -> None:
        # Keep a slider's info button available when its value is read-only.
        if field in sliders:
            sliders[field].scale.set_sensitive(enabled)
            rows[field].set_focusable(enabled)
            rows[field].set_sensitive(enabled or field in help_fields)
            if field in help_fields:
                set_labels_sensitive(rows[field], enabled)
        else:
            rows[field].set_sensitive(enabled)

    def lock_editing(field: str, locked: bool) -> None:
        # Lock the action, not the focus widget. Buttons use the pending
        # dispatch guard; sliders have their own in-flight coalescer.
        if field in spin_locks:
            spin_locks[field](locked)
            return
        choice = choices.get(field)
        for row in (choice["entry"], choice["combo"]) if choice else (rows[field],):
            if isinstance(row, Adw.ComboRow):
                model = row.get_model()
                minimum = 0 if field in programs else 1
                row.set_activatable(not locked and model is not None and model.get_n_items() > minimum)
            elif isinstance(row, Adw.SwitchRow):
                row.set_activatable(not locked)
            elif isinstance(row, Gtk.Editable):
                row.set_editable(not locked)

    def field_at(focus: Any) -> str | None:
        return next((field for field, row in rows.items()
                     if any(_inside(focus, candidate) for candidate in (row, unavailable_rows[field], status_rows[field]))), None)

    def try_focus(widget: Any) -> bool:
        return widget.get_mapped() and widget.is_sensitive() and widget.grab_focus()

    def focus_control(field: str) -> bool:
        if field in sliders:
            return try_focus(sliders[field].scale)
        return try_focus(action_buttons.get(field, rows[field]))

    def focus_field(field: str, *, allow_status: bool = True) -> bool:
        if focus_control(field) or (allow_status and try_focus(status_rows[field])):
            return True
        # Use the closest working field in row order, preferring below on a tie.
        order = list(rows)
        position = order.index(field)
        for distance in range(1, len(order)):
            for index in (position + distance, position - distance):
                if 0 <= index < len(order):
                    neighbor = order[index]
                    if neighbor not in pending and focus_control(neighbor):
                        return True
        # A combined page or a page with a manager may have working rows in
        # an adjacent group even when none of this group's controls can act.
        groups = list(_children_of_type(page, Adw.PreferencesGroup))
        if group in groups:
            position = groups.index(group)
            for distance in range(1, len(groups)):
                for index, direction in ((position + distance, Gtk.DirectionType.TAB_FORWARD),
                                         (position - distance, Gtk.DirectionType.TAB_BACKWARD)):
                    if 0 <= index < len(groups) and groups[index].get_mapped() and groups[index].child_focus(direction):
                        return True
        return False

    def clear_saved(field: str, generation: int) -> bool:
        if status_generation.get(field) == generation and state["status"].get(field) == "Saved":
            state["status"].pop(field, None)
            show_status(field)
        return False

    def show_saved(field: str) -> None:
        state["status"][field] = "Saved"
        show_status(field, "Saved")
        GLib.timeout_add_seconds(3, clear_saved, field, status_generation[field])

    def add_info(row: Any, info: Any) -> None:
        if not isinstance(info, str) or not info.strip():
            return
        label = Gtk.Label(label=info, wrap=True, max_width_chars=40)
        popover = Gtk.Popover()
        popover.set_child(label)
        button = Gtk.MenuButton(icon_name="help-about-symbolic", valign=Gtk.Align.CENTER)
        button.add_css_class("flat")
        button.set_focusable(True)
        button.set_tooltip_text(info)
        button.set_popover(popover)
        row.add_prefix(button)

    for spec in specs:
        field = spec["field"]
        add_row = advanced_expander.add_row if field in advanced_fields else group.add
        status_generation[field] = 0
        absent_reasons[field] = spec.get("absent", "Can't be changed from Settings yet")
        kind = spec.get("kind", "entry")
        title = spec["title"]
        if spec.get("underline_title"):
            title = "<u>" + GLib.markup_escape_text(title) + "</u>"
        signal = spec.get("signal", "")
        event_source = None
        if kind == "action":
            row = Adw.ActionRow(title=title)
            event_source = Gtk.Button(label=spec.get("button", "Run"), valign=Gtk.Align.CENTER)
            action_buttons[field] = event_source
            row.add_suffix(event_source)
            getters[field] = lambda: True
            setters[field] = lambda value: None
            changed_signal = "clicked"
        elif kind == "switch":
            row = Adw.SwitchRow(title=title)
            getters[field] = row.get_active
            setters[field] = lambda value, item=row: item.set_active(_bool(value))
            changed_signal = "notify::active"
        elif kind == "spin":
            adjustment = Gtk.Adjustment(
                value=float(spec.get("minimum", 0.0)),
                lower=float(spec.get("minimum", 0.0)),
                upper=float(spec.get("maximum", 100.0)),
                step_increment=float(spec.get("step", 1.0)),
                page_increment=float(spec.get("page", spec.get("step", 1.0) * 10)),
                page_size=0.0,
            )
            row = Adw.SpinRow.new(adjustment, float(spec.get("climb", 1.0)), int(spec.get("digits", 0)))
            row.set_title(title)
            spin_locks[field] = _spin_keyboard(Gtk, Gdk, row)
            digits = int(spec.get("digits", 0))
            getters[field] = (lambda item=row: int(item.get_value())) if digits == 0 else row.get_value
            setters[field] = lambda value, item=row, default=float(spec.get("minimum", 0.0)): item.set_value(_number(value, default))
            changed_signal = "notify::value"
        elif kind == "slider":
            row = Adw.ActionRow(title=title)
            slider = _LiveSlider(Gtk, Gdk, GLib, spec,
                                 lambda value, key=field: send_slider(key, value),
                                 lambda key=field: refresh(key))
            sliders[field] = slider
            event_source = scale = slider.scale
            row.add_suffix(scale)

            def set_slider(value: Any, item: Any = scale, target: Any = row) -> None:
                adjustment = item.get_adjustment()
                number = _number(value, adjustment.get_lower())
                in_range = adjustment.get_lower() <= number <= adjustment.get_upper()
                target.set_subtitle("" if in_range else f"Current value: {number:g}")
                item.set_draw_value(in_range)
                item.set_value(number)

            setters[field] = set_slider
            changed_signal = "value-changed"
        elif kind == "program":
            row = Adw.ComboRow(title=title, model=Gtk.StringList.new(["More programs…"]))
            row.set_use_markup(True)
            data = programs[field] = {"row": row, "values": [more], "icons": [None], "offered": [], "details": {}}
            undo = Gtk.Button.new_from_icon_name("edit-undo-symbolic")
            undo.add_css_class("flat")
            undo.set_valign(Gtk.Align.CENTER)
            undo.set_tooltip_text("Use the unit's own choice")
            undo.update_property([Gtk.AccessibleProperty.LABEL], ["Use the unit's own choice"])
            undo.set_visible(False)
            row.add_suffix(undo)
            data["undo"] = undo

            def factory_for(data: dict[str, Any] = data) -> Any:
                factory = Gtk.SignalListItemFactory()
                def setup(_factory: Any, item: Any) -> None:
                    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
                    outer.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
                    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                    box.append(Gtk.Image())
                    box.append(Gtk.Label(xalign=0))
                    outer.append(box)
                    item.set_child(outer)
                def bind(_factory: Any, item: Any) -> None:
                    outer = item.get_child()
                    separator = outer.get_first_child()
                    box = separator.get_next_sibling()
                    image = box.get_first_child()
                    label = image.get_next_sibling()
                    position = item.get_position() if _factory is data.get("list_factory") else data["row"].get_selected()
                    separator.set_visible(position == len(data["values"]) - 1 and position > 0 and _factory is data.get("list_factory"))
                    icon = data["icons"][position] if position < len(data["icons"]) else None
                    if isinstance(icon, str) and icon.startswith("/"):
                        image.set_from_file(icon)
                    elif isinstance(icon, str) and icon:
                        image.set_from_icon_name(icon)
                    else:
                        image.clear()
                    image.set_visible(bool(icon))
                    string = item.get_item()
                    label.set_label(string.get_string() if string is not None else "")
                factory.connect("setup", setup)
                factory.connect("bind", bind)
                return factory
            row.set_factory(factory_for())
            data["list_factory"] = factory_for()
            row.set_list_factory(data["list_factory"])
            getters[field] = lambda item=row, data=data: data["values"][item.get_selected()] if 0 <= item.get_selected() < len(data["values"]) else None
            setters[field] = lambda value, item=row, data=data: item.set_selected(data["values"].index(value) if value in data["values"] else Gtk.INVALID_LIST_POSITION)
            undo.connect("clicked", lambda _button, key=field: begin_program_mutation(key, None))
            def single_available(key: str) -> bool:
                return (state["hydrated"] and key not in pending and key not in readonly_signals
                        and key not in static_signals and len(programs[key]["values"]) == 1)
            def activate_single(_row: Any, key: str = field) -> None:
                if single_available(key):
                    open_more(key)
            row.connect("activate", activate_single)
            click = Gtk.GestureClick.new()
            click.set_button(1)
            click.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
            def click_single(gesture: Any, _count: int, _x: float, _y: float, key: str = field) -> None:
                if single_available(key):
                    gesture.set_state(Gtk.EventSequenceState.CLAIMED)
                    open_more(key)
            click.connect("pressed", click_single)
            row.add_controller(click)
            changed_signal = "notify::selected"
        elif kind == "combo":
            options = spec["options"]
            typed = bool(options) and isinstance(options[0], dict)
            values = [item["value"] for item in options] if typed else [str(item) for item in options]
            labels = [item["label"] for item in options] if typed else values
            row = Adw.ComboRow(title=title, model=Gtk.StringList.new(labels))
            _combo_search(Gtk, Gdk, row)
            if hasattr(row, "set_enable_search"):
                row.set_enable_search(len(values) > 20)
            aliases = {str(key): str(value) for key, value in spec.get("aliases", {}).items()}
            def get_combo(item: Any = row, choices: list[Any] = values) -> Any:
                index = item.get_selected()
                return choices[index] if 0 <= index < len(choices) else ""
            def set_combo(value: Any, item: Any = row, choices: list[Any] = values, names: dict[str, str] = aliases, original: list[Any] = list(values), original_labels: list[str] = list(labels), allow_unknown: bool = typed) -> None:
                selected = names.get(str(value), str(value)) if not allow_unknown else value
                choices[:] = original
                names_list = list(original_labels)
                if allow_unknown and selected not in choices:
                    choices.insert(0, selected)
                    names_list.insert(0, str(selected))
                model = item.get_model()
                if model is None or [model.get_string(i) for i in range(model.get_n_items())] != names_list:
                    item.set_model(Gtk.StringList.new(names_list))
                item.set_selected(choices.index(selected) if selected in choices else 0)
            getters[field] = get_combo
            setters[field] = set_combo
            changed_signal = "notify::selected"
        else:
            row = Adw.EntryRow(title=title)
            row.set_show_apply_button(True)
            getters[field] = row.get_text
            setters[field] = lambda value, item=row: item.set_text("" if value is None else str(value))
            changed_signal = "apply"
        add_info(row, spec.get("info"))
        rows[field] = row
        set_control_sensitive(field, False)
        add_row(row)
        if kind == "choice":
            combo = Adw.ComboRow(title=title)
            add_info(combo, spec.get("info"))
            _combo_search(Gtk, Gdk, combo)
            combo.set_visible(False)
            combo.set_sensitive(False)
            add_row(combo)
            choices[field] = {"entry": row, "combo": combo, "values": [],
                              "empty_label": spec.get("absent", "No selection")}
        status_row = Adw.ActionRow(focusable=True, activatable=False, selectable=False)
        # It can be handed focus, but must never be an arrow destination.
        status_row._settings_status_line = True
        status_row.set_visible(False)
        status_rows[field] = status_row
        unavailable = Adw.ActionRow(title=title, subtitle=absent_reasons[field],
                                    focusable=False, activatable=False, selectable=False)
        add_info(unavailable, spec.get("info"))
        if field in help_fields:
            set_labels_sensitive(unavailable, False)
        else:
            unavailable.set_sensitive(False)
        unavailable.set_visible(False)
        unavailable_rows[field] = unavailable
        add_row(unavailable)
        add_row(status_row)
        if signal:
            static_signals[field] = signal
            show_status(field, "Can't be changed from Settings yet", signal)
        else:
            row.set_visible(False)
            unavailable.set_subtitle("Reading Caduceus…")
            unavailable.set_visible(True)

        def on_changed(_row: Any, _param: Any = None, selected: str = field) -> None:
            if state["hydrating"] or not (state["hydrated"] or selected in returned_fields):
                return
            if selected in pending:
                # A direct switch/pick change can bypass row activation (for
                # example by touching its suffix). Keep the value on display.
                displayed = getters.get(selected)
                if selected not in action_buttons and displayed is not None and displayed() != pending[selected]:
                    state["hydrating"] = True
                    try:
                        setters[selected](pending[selected])
                    finally:
                        state["hydrating"] = False
                return
            if selected in static_signals or selected in readonly_signals:
                return
            if selected in sliders:
                slider = sliders[selected]
                if not slider.scale.is_sensitive():
                    return
                if status_rows[selected].get_visible():
                    status_generation[selected] += 1
                    state["status"].pop(selected, None)
                    show_status(selected)
                rows[selected].set_subtitle("")
                slider.scale.set_draw_value(True)
                slider.moved()
                return
            previous = state["values"].get(selected)
            pick = value = getters[selected]()
            if selected in programs and value is more:
                state["hydrating"] = True
                try:
                    setters[selected](previous)
                finally:
                    state["hydrating"] = False
                open_more(selected)
                return
            if selected in choices and rows[selected] is choices[selected]["combo"] and value is None:
                return
            if value == previous and selected not in action_buttons:
                return
            if selected in numeric_choices and rows[selected] is choices[selected]["entry"]:
                try:
                    number = float(value)
                    if not math.isfinite(number):
                        raise ValueError("not finite")
                except (ValueError, OverflowError):
                    status_generation[selected] += 1
                    state["status"][selected] = "Not saved"
                    show_status(selected, "Not saved", "not a number")
                    return
                value = int(number) if number.is_integer() else number
            status_generation[selected] += 1
            state["status"].pop(selected, None)
            row = rows[selected]
            if isinstance(row, Adw.ComboRow):
                focus = _focus(row)
                # The picker's popover may have unmapped while GtkRoot
                # still reports one of its children as the focus widget.
                if focus is None or (_inside(focus, row) and not focus.get_mapped()):
                    row.grab_focus()
            pending[selected] = pick
            lock_editing(selected, True)
            show_status(selected, "Saving…")
            start_mutation(selected, value, previous)

        (event_source if event_source is not None else row).connect(changed_signal, on_changed)
        if kind == "choice":
            combo.connect("notify::selected", on_changed)
        if kind in ("entry", "choice"):
            def on_entry_changed(_row: Any, selected: str = field) -> None:
                if ((state["hydrated"] or selected in returned_fields)
                        and not state["hydrating"] and selected not in pending
                        and selected not in readonly_signals):
                    status_generation[selected] += 1
                    state["status"].pop(selected, None)
                    show_status(selected)
            row.connect("changed", on_entry_changed)

    if advanced_expander is not None:
        group.add(advanced_expander)

    def update_advanced_visibility() -> None:
        if advanced_expander is not None:
            advanced_expander.set_visible(any(rows[field].get_visible() or unavailable_rows[field].get_visible()
                                              or status_rows[field].get_visible() for field in advanced_fields))

    def reveal_row(field: str) -> None:
        rows[field].set_visible(True)
        unavailable_rows[field].set_visible(False)

    def resolve_lost_reply(field: str, actual: Any, *, writable: bool) -> bool:
        attempt = lost_replies.get(field)
        if attempt is None:
            return False
        wanted, signal = attempt
        confirmed = field not in action_buttons and actual is not None and actual == wanted
        settled = confirmed or field in late_reads
        slider = sliders.get(field)
        if slider:
            if not settled or actual is None:
                if writable:
                    # The first mismatch is not a verdict on the owner's pick.
                    show_status(field)
                return True
            owned = slider.pending or slider.held
            pick = slider.wire_value(slider.scale.get_value())
            # Owner input can choose the same number as the lost attempt.
            follow_up = writable and owned and pick != actual
            if not owned:
                setters[field](state["values"][field])
            if writable:
                state["values"][field] = actual
            lost_replies.pop(field)
            late_reads.discard(field)
            slider.reconciled(follow_up)
            if writable:
                if confirmed and not follow_up:
                    show_saved(field)
                elif owned:
                    show_status(field)
                else:
                    show_status(field, _UNCONFIRMED, signal)
            return True
        if settled:
            lost_replies.pop(field)
            late_reads.discard(field)
            pending.pop(field, None)
            lock_editing(field, False)
        elif writable:
            # Paint what the first GET actually saw, but keep new input on
            # this field gated until the bounded late read has had its turn.
            pending[field] = getters[field]()
            lock_editing(field, True)
        if writable and confirmed:
            show_saved(field)
        elif writable or not (field in readonly_signals or field in static_signals):
            show_status(field, _UNCONFIRMED, signal)
        return True

    def apply_values(values: dict[str, Any], options: dict[str, Any], readonly: dict[str, Any], saved: set[str]) -> None:
        focus = _focus(group)
        field_with_focus = field_at(focus)
        previously_readonly = set(readonly_signals)
        readonly_signals.clear()
        readonly_signals.update((field, signal) for field, signal in readonly.items()
                                if field in rows and isinstance(signal, str) and signal)
        state["hydrating"] = True
        try:
            details = state.get("details", {})
            for field, data in programs.items():
                if field in pending and field not in lost_replies:
                    continue
                raw = options.get(field)
                offered = [item for item in raw if isinstance(item, dict) and isinstance(item.get("value"), str) and isinstance(item.get("label"), str)] if isinstance(raw, list) else []
                detail = details.get(field) if isinstance(details.get(field), dict) else {}
                value = values.get(field)
                entries = list(offered)
                if value is not None and not any(item["value"] == value for item in entries):
                    entries.insert(0, {"value": value, "label": detail.get("name") or "", "icon": detail.get("icon")})
                data["offered"], data["details"] = offered, detail
                data["values"] = [item["value"] for item in entries] + [more]
                data["icons"] = [item.get("icon") for item in entries] + [None]
                data["row"].set_model(Gtk.StringList.new([item["label"] for item in entries] + ["More programs…"]))
                # Adwaita's current-item list exposes the underlying selection.
                # Permit no current program instead of auto-selecting the sentinel.
                for view in _children_of_type(data["row"], Gtk.ListView):
                    model = view.get_model()
                    if isinstance(model, Gtk.NoSelection):
                        filtered = model.get_model()
                        if isinstance(filtered, Gtk.SelectionFilterModel):
                            selection = filtered.get_model()
                            if isinstance(selection, Gtk.SingleSelection):
                                selection.set_autoselect(False)
                                selection.set_can_unselect(True)
                data["row"].set_activatable(True)
                fallback = detail.get("fell_back_from")
                if isinstance(fallback, dict) and fallback.get("value") and detail.get("name"):
                    removed = fallback.get("label") or "the program you chose"
                    subtitle = GLib.markup_escape_text(f'{detail["name"]}, because {removed} was removed')
                elif detail.get("agrees") is False and isinstance(detail.get("differs"), int) and detail["differs"] > 0:
                    subtitle = "Some formats open in another program"
                elif not offered and value is None:
                    subtitle = program_specs[field].get("none", "")
                else:
                    subtitle = ""
                data["row"].set_subtitle(subtitle)
                data["undo"].set_visible(bool(detail.get("own")))
            if reset_group is not None:
                reset_group.set_visible(any(data["details"].get("own") for data in programs.values()))
            for field, choice in choices.items():
                if field in pending and field not in lost_replies:
                    continue
                raw = options.get(field)
                offered = [item for item in raw if isinstance(item, dict) and "value" in item and isinstance(item.get("label"), str)] if isinstance(raw, list) else []
                entry, combo = choice["entry"], choice["combo"]
                if offered:
                    offered_values = [item["value"] for item in offered]
                    labels = [item["label"] for item in offered]
                    value = values.get(field)
                    if value is None:
                        offered_values.insert(0, None)
                        labels.insert(0, choice["empty_label"])
                    elif value not in offered_values:
                        offered_values.insert(0, value)
                        labels.insert(0, str(value))
                    choice["values"] = offered_values
                    if labels != choice.get("labels"):
                        combo.set_model(Gtk.StringList.new(labels))
                        choice["labels"] = labels
                    if hasattr(combo, "set_enable_search"):
                        combo.set_enable_search(len(offered) > 20)
                    entry.set_visible(False)
                    rows[field] = combo
                    getters[field] = lambda item=combo, data=choice: data["values"][item.get_selected()] if 0 <= item.get_selected() < len(data["values"]) else None
                    setters[field] = lambda value, item=combo, data=choice: item.set_selected(data["values"].index(value) if value in data["values"] else Gtk.INVALID_LIST_POSITION)
                else:
                    combo.set_visible(False)
                    rows[field] = entry
                    getters[field] = entry.get_text
                    setters[field] = lambda value, item=entry: item.set_text("" if value is None else str(value))
            for field, row in rows.items():
                if field in pending and field not in lost_replies:
                    reveal_row(field)
                    set_control_sensitive(field, True)
                    show_status(field, "Saving…")
                    continue
                slider = sliders.get(field)
                readonly_signal = readonly_signals.get(field)
                value = values.get(field)
                if slider and value is not None:
                    number = _number(value, math.nan)
                    value = number if math.isfinite(number) else None
                lost_slider = slider is not None and field in lost_replies
                if lost_slider:
                    # A read can take focus away. Preserve an owner's hold
                    # even if it did not generate a value-changed signal.
                    slider.pending |= slider.held
                if slider and slider.protected and not readonly_signal and not lost_slider:
                    # A prior bad read may have hidden the slider. Recover
                    # its visibility without hydrating over the held value.
                    reveal_row(field)
                    set_control_sensitive(field, field not in static_signals)
                    if field in slider_reads:
                        slider.readback_pending = True
                    continue
                slider_read = field in slider_reads
                slider_reads.discard(field)
                writing_slider = bool(slider and slider.in_flight and not lost_slider)
                defer_value = bool(slider and readonly_signal and (slider.held or writing_slider))
                if slider and readonly_signal:
                    if not lost_slider:
                        slider.discard()
                    slider.dragging = False
                    slider.held_keys.clear()
                available = (field in programs or field in action_buttons or value is not None
                             or (field in choices and row is choices[field]["combo"]))
                hide_absent = field in hidden_absent_fields and not available and not readonly_signal and field not in static_signals
                show_unavailable = not available and (field not in static_signals or bool(readonly_signal)) and not hide_absent
                row.set_visible(not show_unavailable and not hide_absent)
                unavailable_rows[field].set_visible(show_unavailable)
                if hide_absent:
                    show_status(field)
                if show_unavailable:
                    unavailable_rows[field].set_subtitle("" if readonly_signal else absent_reasons[field])
                    if not readonly_signal:
                        show_status(field)
                previous = state["values"].get(field)
                if available and (not defer_value or lost_slider):
                    # A lost slider write still needs the body's value, but
                    # its resolver decides whether that value may move the knob.
                    if not lost_slider:
                        setters[field](value)
                    state["values"][field] = value if slider or field in programs else getters[field]()
                actual = slider.wire_value(value) if slider is not None and value is not None else value
                if readonly_signal:
                    show_readonly(field, readonly_signal)
                    set_control_sensitive(field, False)
                    resolve_lost_reply(field, actual, writable=False)
                    if slider and defer_value and not writing_slider and not lost_slider:
                        GLib.idle_add(refresh)
                    continue
                if field in static_signals:
                    signal = static_signals[field]
                    if signal in _SWAY_ONLY_SIGNALS:
                        show_readonly(field, signal)
                    else:
                        show_status(field, "Can't be changed from Settings yet", signal)
                    set_control_sensitive(field, False)
                    resolve_lost_reply(field, actual, writable=False)
                elif not available:
                    set_control_sensitive(field, False)
                    resolve_lost_reply(field, actual, writable=False)
                else:
                    set_control_sensitive(field, True)
                    if field in previously_readonly:
                        show_status(field)
                    if not resolve_lost_reply(field, actual, writable=True) and (field in saved or slider_read):
                        if slider and slider.wire_value(state["values"][field]) != previous:
                            show_status(field, "Not saved", "settings-readback-mismatch")
                        else:
                            show_saved(field)
        finally:
            state["hydrating"] = False
        update_advanced_visibility()
        group.set_visible(read_error.get_visible() or any(row.get_visible() for row in rows.values())
                          or any(row.get_visible() for row in unavailable_rows.values())
                          or any(row.get_visible() for row in status_rows.values()))
        if field_with_focus is not None and (not focus.get_mapped() or not focus.is_sensitive()):
            focus_field(field_with_focus)

    def fail_read(signal: str, settled: set[str]) -> bool:
        nonlocal read_focus_field
        if group_description is not None:
            group.set_description("")
        focus = _focus(group)
        for field in lost_replies.keys() & sliders.keys():
            slider = sliders[field]
            slider.pending |= slider.held
        state["hydrated"] = False
        returned_fields.clear()
        read_error.set_subtitle(GLib.markup_escape_text(signal))
        read_error.set_activatable(True)
        read_error.set_visible(True)
        group.set_visible(True)
        selectable_subtitle(read_error)
        if _inside(focus, group) and not _inside(focus, read_error):
            read_focus_field = field_at(focus)
            read_error.grab_focus()
        for field, row in rows.items():
            row.set_visible(False)
            show_status(field)
            unavailable_rows[field].set_visible(False)
            set_control_sensitive(field, False)
        # A write can have returned without a usable confirming read. Keep
        # just its own row visible, but don't enable an unconfirmed value.
        for field in settled:
            reveal_row(field)
            if field not in sliders or field not in lost_replies:
                show_status(field, _UNCONFIRMED, signal)
        update_advanced_visibility()
        return False

    def finish_read(generation: int, receipt: dict[str, Any] | None, error: str | None) -> bool:
        nonlocal read_focus_field
        if generation != state["read_generation"]:
            return False
        # One fresh GET can follow multiple successful PATCHes. A superseded
        # GET leaves their rows pending for the newer read's completion.
        for field in awaiting_read:
            if field in pending and field not in lost_replies:
                pending.pop(field)
                lock_editing(field, False)
        settled = awaiting_read | slider_reads | lost_replies.keys()
        if error is not None or receipt is None or not _receipt_ok(receipt) or not isinstance(receipt.get("values"), dict):
            return fail_read(error or (_refusal_signal(receipt) if receipt is not None else "") or "Settings read refused", settled)
        options = receipt.get("options")
        readonly = receipt.get("readonly")
        state["details"] = receipt.get("details") if isinstance(receipt.get("details"), dict) else {}
        state["applications"] = receipt.get("applications") if isinstance(receipt.get("applications"), list) else []
        try:
            apply_values(receipt["values"], options if isinstance(options, dict) else {},
                         readonly if isinstance(readonly, dict) else {}, awaiting_read - lost_replies.keys())
            if group_description is not None:
                desc = group_description(receipt) or ""
                group.set_description(GLib.markup_escape_text(desc))
        except Exception:
            return fail_read("Caduceus returned an invalid receipt", settled)
        awaiting_read.clear()
        returned_fields.clear()
        state["hydrated"] = True
        if _inside(_focus(group), read_error):
            if read_focus_field is None or not focus_field(read_focus_field):
                any(focus_field(field) for field in rows)
        read_focus_field = None
        read_error.set_visible(False)
        group.set_visible(any(row.get_visible() for row in rows.values())
                          or any(row.get_visible() for row in unavailable_rows.values())
                          or any(row.get_visible() for row in status_rows.values()))
        if on_read is not None:
            on_read(receipt)
        next_reset()
        return False

    def read_door() -> dict[str, Any]:
        return _read_settings(family, required_route)

    def refresh(message_field: str | None = None) -> bool:
        if message_field is not None:
            slider_reads.add(message_field)
        state["read_generation"] += 1
        generation = state["read_generation"]
        read_error.set_activatable(False)
        _background(GLib, read_door, lambda receipt, error: finish_read(generation, receipt, error))
        return False

    def send_slider(field: str, value: int | float) -> bool:
        previous = state["values"].get(field)
        if field in static_signals or field in readonly_signals or field in lost_replies or value == previous:
            return False
        slider_reads.discard(field)
        start_mutation(field, value, previous)
        return True

    def recheck_lost_reply(field: str, attempt: tuple[Any, str]) -> bool:
        if lost_replies.get(field) is attempt:
            late_reads.add(field)
            refresh()
        return False

    def finish_mutation(field: str, value: Any, previous: Any, receipt: dict[str, Any] | None,
                        error: str | None, http_refusal: str) -> bool:
        slider = sliders.get(field)
        if receipt is not None and _receipt_ok(receipt):
            if slider:
                if field in readonly_signals:
                    slider.complete(False)
                    refresh()
                else:
                    state["values"][field] = value
                    slider.complete(True)
                return False
            awaiting_read.add(field)
            refresh()
            return False
        refusal = _refusal_signal(receipt) if receipt is not None else http_refusal
        staff_signal = _signal(receipt) if receipt is not None else ""
        if (error != "settings-worker-start-failed" and not refusal and not staff_signal
                and (receipt is None or receipt.get("ok") is not False)):
            # A missing verdict is not a refusal: the device may have saved
            # the change. Read it back, never send the write again.
            attempt = lost_replies[field] = (value, error or "")
            if slider:
                # Keep the coalescer's write slot occupied until the read
                # decides this attempt, without gating the owner's motion.
                slider.readback_pending = False
            refresh()
            GLib.timeout_add(_LOST_REPLY_RECHECK_MS, recheck_lost_reply, field, attempt)
            return False
        signal = error or refusal or staff_signal or "Setting refused"
        sway_only = signal in _SWAY_ONLY_SIGNALS or staff_signal in _SWAY_ONLY_SIGNALS
        if slider:
            slider.complete(False)
        else:
            pending.pop(field)
            lock_editing(field, False)
        state["hydrating"] = True
        try:
            setters[field](previous)
            if not unavailable_rows[field].get_visible():
                # A definite refusal leaves the last confirmed pick intact.
                # Restore just this field if the group read still has failed.
                reveal_row(field)
            if sway_only:
                static_signals[field] = staff_signal if staff_signal in _SWAY_ONLY_SIGNALS else signal
                show_readonly(field, static_signals[field])
            else:
                sentence = next((text for prefix, text in program_specs.get(field, {}).get("refusal_sentences", {}).items() if signal.startswith(prefix)), "")
                show_status(field, "Not saved", signal if not sentence else "")
                if sentence:
                    rows[field].set_subtitle(GLib.markup_escape_text(sentence) + "\n<small>" + GLib.markup_escape_text(signal) + "</small>")
                    selectable_subtitle(rows[field])
                standing = staff_signal or refusal
                if standing.startswith(("unsupported:", "privilege:")):
                    static_signals[field] = standing
            if slider and field in static_signals:
                slider.dragging = False
            enabled = (not unavailable_rows[field].get_visible()
                       and field not in static_signals and field not in readonly_signals)
            if enabled and not state["hydrated"]:
                returned_fields.add(field)
            if _inside(_focus(group), rows[field]):
                try_focus(status_rows[field])
            set_control_sensitive(field, enabled)
        finally:
            state["hydrating"] = False
        next_reset()
        return False

    def start_mutation(field: str, value: Any, previous: Any, add_request: dict[str, Any] | None = None) -> None:
        def write() -> tuple[dict[str, Any] | None, str]:
            from ._attendance import ATTENDANCE_REFUSALS, GATE

            def send() -> dict[str, Any]:
                door = next((spec.get("door") for spec in specs if spec["field"] == field), None)
                if add_request is not None:
                    return _settings_request(f'/api/v1/settings/{family}/add', add_request)
                return _write_settings(family, field, value, door, mutation_method,
                                       action=field in action_buttons)

            try:
                stale_attendance = GATE.attendance
                receipt = send()
                if (not _receipt_ok(receipt) and _refusal_signal(receipt) in ATTENDANCE_REFUSALS
                        and GATE.reopen_inline(page, stale_attendance=stale_attendance)):
                    receipt = send()
                return receipt, ""
            except _HTTPRefusal as refusal:
                return None, str(refusal)

        def finish(result: tuple[dict[str, Any] | None, str] | None, error: str | None) -> bool:
            receipt, refusal = result if result is not None else (None, "")
            return finish_mutation(field, value, previous, receipt, error, refusal)

        _background(GLib, write, finish)

    def begin_program_mutation(field: str, value: Any, add_request: dict[str, Any] | None = None) -> None:
        if field in pending or field in readonly_signals or field in static_signals:
            return
        previous = state["values"].get(field)
        status_generation[field] += 1
        state["status"].pop(field, None)
        pending[field] = value
        lock_editing(field, True)
        show_status(field, "Saving…")
        start_mutation(field, value, previous, add_request)

    def open_more(field: str) -> None:
        data = programs[field]
        show_status(field, "Looking for programs…")
        def finished(receipt: dict[str, Any] | None, error: str | None) -> bool:
            show_status(field)
            current = state["values"].get(field)
            if error is None and receipt is not None and _receipt_ok(receipt) and isinstance(receipt.get("applications"), list):
                state["applications"] = receipt["applications"]
            if error is None and receipt is not None and _receipt_ok(receipt) and isinstance(receipt.get("values"), dict):
                current = receipt["values"].get(field, current)
            if error is None and receipt is not None and _receipt_ok(receipt) and on_read is not None:
                on_read(receipt)
            try:
                from ._program_sheet import open_program_sheet
                open_program_sheet(data["row"], title=program_specs[field]["sheet_title"], field=field,
                                   applications=state.get("applications", []), current=current,
                                   on_pick=lambda value: begin_program_mutation(field, value),
                                   on_add=lambda request: begin_program_mutation(field, None, request))
            except ImportError:
                show_status(field, "Couldn't open the program chooser.")
            return False
        _background(GLib, read_door, finished)

    def next_reset() -> None:
        if reset_queue and not pending and not awaiting_read and not lost_replies:
            begin_program_mutation(reset_queue.pop(0), None)

    if programs:
        reset_group = Adw.PreferencesGroup()
        reset_row = Adw.ButtonRow(title="Reset all")
        reset_group.add(reset_row)
        reset_group.set_visible(False)
        page.add(reset_group)
        page._settings_reset_group = reset_group
        _connect_row_navigation(reset_row, Gtk, Adw, GObject)
        def confirm_reset(_row: Any) -> None:
            dialog = Adw.AlertDialog(heading="Reset all default programs?")
            dialog.add_response("cancel", "Cancel")
            dialog.add_response("reset", "Reset all")
            dialog.set_response_appearance("reset", Adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response("cancel")
            dialog.set_close_response("cancel")
            def responded(_dialog: Any, response: str) -> None:
                if response == "reset":
                    reset_queue[:] = [field for field, data in programs.items() if data["details"].get("own")]
                    next_reset()
            dialog.connect("response", responded)
            dialog.present(page)
        reset_row.connect("activated", confirm_reset)

    _connect_row_navigation(read_error, Gtk, Adw, GObject)
    read_error.connect("activated", lambda _row: refresh())
    refresh()
    return page
