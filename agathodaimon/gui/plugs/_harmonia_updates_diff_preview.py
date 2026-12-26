"""GTK measuring widget for an expanded update diff."""
from __future__ import annotations

from typing import Any

from gi.repository import Gtk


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
