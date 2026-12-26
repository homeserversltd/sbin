"""Coalesced slider writes and readback."""
from __future__ import annotations

from typing import Any

_SLIDER_WRITE_INTERVAL_US = 300_000
_SLIDER_SETTLE_MS = 150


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
