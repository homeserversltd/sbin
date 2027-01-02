"""GTK Input plug for the admitted settings/input Caduceus route."""
from __future__ import annotations

from ._common import build_settings_widget

PLUG = {"id": "input", "title": "Keyboard & Mouse", "icon": "input-keyboard-symbolic", "order": 60, "parent": None}

KEYBOARD_SPECS = [
    {"field": "keyboard_layout", "title": "Keyboard layout", "kind": "choice"},
    {"field": "keyboard_variant", "title": "Keyboard variant", "kind": "choice"},
    {"field": "caps_lock_behavior", "title": "Caps Lock behavior", "kind": "choice"},
    {"field": "repeat_rate", "title": "Repeat rate", "kind": "spin", "minimum": 0, "maximum": 1000,
     "advanced": True, "info": "Characters per second when a key is held down."},
    {"field": "repeat_delay", "title": "Repeat delay (ms)", "kind": "spin", "minimum": 0, "maximum": 10000,
     "advanced": True, "info": "Milliseconds a key must be held before it starts repeating."},
]

_ACCEL = [{"value": "adaptive", "label": "Adaptive"}, {"value": "flat", "label": "Flat"}]
_TAP_MAP = [{"value": "lrm", "label": "2-finger Right · 3-finger Middle"},
            {"value": "lmr", "label": "2-finger Middle · 3-finger Right"}]
_MARKS = [0.5, {"value": 1.0, "label": "Normal"}, 2.0, 3.0]
_POINTER_MARKS = [-1.0, {"value": 0.0, "label": "Normal"}, 1.0]

MOUSE_SPECS = [
    {"field": "pointer_speed", "title": "Pointer sensitivity", "kind": "slider", "minimum": -1.0, "maximum": 1.0, "step": 0.05, "digits": 2,
     "marks": _POINTER_MARKS, "snap": False},
    {"field": "scroll_factor", "title": "Scroll speed", "kind": "slider", "minimum": 0.25, "maximum": 3.0, "step": 0.05, "digits": 2,
     "marks": _MARKS, "snap": False, "info": "How far a page moves for each click of the mouse wheel. Lower is gentler."},
    {"field": "natural_scroll", "title": "Natural scrolling", "kind": "switch"},
    {"field": "left_handed", "title": "Left-handed buttons", "kind": "switch"},
    {"field": "middle_button_emulation", "title": "Middle-click emulation", "kind": "switch",
     "info": "Press left and right mouse buttons together to middle-click."},
    {"field": "accel_profile", "title": "Pointer acceleration", "kind": "combo", "options": _ACCEL, "advanced": True},
]

TOUCHPAD_SPECS = [
    {"field": "tap_to_click", "title": "Tap to click", "kind": "switch"},
    {"field": "touchpad_natural_scroll", "title": "Natural scrolling", "kind": "switch"},
    {"field": "touchpad_pointer_speed", "title": "Pointer sensitivity", "kind": "slider", "minimum": -1.0, "maximum": 1.0, "step": 0.05, "digits": 2,
     "marks": _POINTER_MARKS, "snap": False},
    {"field": "touchpad_scroll_factor", "title": "Scroll speed", "kind": "slider", "minimum": 0.25, "maximum": 3.0, "step": 0.05, "digits": 2,
     "marks": _MARKS, "snap": False, "info": "How far a page moves when scrolling on the touchpad. Lower is gentler."},
    {"field": "touchpad_middle_button_emulation", "title": "Middle-click emulation", "kind": "switch",
     "info": "Press left and right buttons together to middle-click."},
    {"field": "disable_while_typing", "title": "Disable while typing", "kind": "switch"},
    {"field": "touchpad_left_handed", "title": "Left-handed buttons", "kind": "switch"},
    {"field": "gesture_workspace_swipe", "title": "3-finger swipe left/right: switch workspaces", "kind": "switch"},
    {"field": "gesture_app_launcher", "title": "3-finger swipe up: open app launcher", "kind": "switch"},
    {"field": "gesture_toggle_bar", "title": "3-finger swipe down: show or hide bar", "kind": "switch"},
    {"field": "tap_and_drag", "title": "Tap and drag", "kind": "switch", "advanced": True, "info": "Double-tap and hold to drag items."},
    {"field": "tap_drag_lock", "title": "Drag lock", "kind": "switch", "advanced": True, "info": "Keep dragging briefly after lifting your finger."},
    {"field": "tap_button_map", "title": "Multi-finger tap mapping", "kind": "combo", "options": _TAP_MAP, "advanced": True},
    {"field": "click_method", "title": "Click method", "kind": "combo", "advanced": True,
     "options": [{"value": "button_areas", "label": "Bottom click zones"}, {"value": "clickfinger", "label": "Multi-finger click"}, {"value": "none", "label": "Disabled"}]},
    {"field": "clickfinger_button_map", "title": "Multi-finger click mapping", "kind": "combo", "options": _TAP_MAP, "advanced": True},
    {"field": "scroll_method", "title": "Scroll method", "kind": "combo", "advanced": True,
     "options": [{"value": "two_finger", "label": "Two-finger scroll"}, {"value": "edge", "label": "Edge scroll"}, {"value": "none", "label": "Disabled"}]},
    {"field": "disable_on_external_mouse", "title": "Disable when external mouse connected", "kind": "switch", "advanced": True},
    {"field": "touchpad_accel_profile", "title": "Pointer acceleration", "kind": "combo", "options": _ACCEL, "advanced": True},
]

SPECS = MOUSE_SPECS + TOUCHPAD_SPECS
for spec in SPECS:
    spec["hide_absent"] = True


def _device_banner(receipt, key, prefix):
    devices = receipt.get("devices", {})
    names = devices.get(key) if isinstance(devices, dict) else None
    if isinstance(names, list) and names and all(isinstance(name, str) for name in names):
        return f"{prefix}: {', '.join(names)}"
    return ""


def build_widget():
    page = build_settings_widget(PLUG, "keyboard", "Keyboard", KEYBOARD_SPECS,
                                 required_route="/api/v1/settings/keyboard/read",
                                 advanced_title="Advanced", advanced_subtitle="Key repeat rate and delay")
    build_settings_widget(PLUG, "input", "Mouse", MOUSE_SPECS,
                          required_route="/api/v1/settings/input/read", page=page,
                          advanced_title="Advanced", advanced_subtitle="Pointer acceleration",
                          group_description=lambda receipt: _device_banner(receipt, "mouse", "Detected"))
    build_settings_widget(PLUG, "input", "Touchpad", TOUCHPAD_SPECS,
                          required_route="/api/v1/settings/input/read", page=page,
                          advanced_title="Advanced", advanced_subtitle="Tap-drag, click and scroll methods, external mouse, acceleration",
                          group_description=lambda receipt: _device_banner(receipt, "touchpad", "Touchpad detected"))
    return page
