"""Keyboard settings plug."""
from ._common import build_settings_widget

PLUG = None
SPECS = [
    {"field": "keyboard_layout", "title": "Keyboard layout", "kind": "choice"},
    {"field": "keyboard_variant", "title": "Keyboard variant", "kind": "choice"},
    {"field": "caps_lock_behavior", "title": "Caps Lock behavior", "kind": "choice"},
    {"field": "repeat_rate", "title": "Repeat rate", "kind": "spin", "minimum": 0, "maximum": 1000,
     "advanced": True, "info": "Characters per second when a key is held down."},
    {"field": "repeat_delay", "title": "Repeat delay (ms)", "kind": "spin", "minimum": 0, "maximum": 10000,
     "advanced": True, "info": "Milliseconds a key must be held before it starts repeating."},
]


def build_widget():
    raise RuntimeError("keyboard plug is retired; use Keyboard & Mouse")
