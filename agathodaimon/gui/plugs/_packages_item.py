"""The GTK list store item, imported only when building the Packages pane."""
from __future__ import annotations


from gi.repository import GObject


class PkgItem(GObject.Object):
    def __init__(self, data):
        super().__init__()
        self.data = data
