"""Debian packages, projected from the Caduceus packages doors."""
from __future__ import annotations

import os
from ._attendance import ATTENDANCE_REFUSALS, GATE
from ._common import _background, _receipt_ok, _refusal_signal, _settings_request
from .notifications import _profile
from ._packages_support import (
    _BASE,
    _SEARCH,
    _LIST,
    _DETAILS,
    _SIMULATE,
    _APPLY,
    _STATUS,
    _REFRESH,
    _size,
    _reason,
    _task_status,
)
from ._packages_controller import PackagesController


PLUG = None if _profile() == "homeserver" else {
    "id": "packages", "title": "Packages", "icon": "system-software-install-symbolic",
    "order": 15, "parent": None,
}

_PKG_ITEM = None


def build_widget():
    controller = PackagesController()
    widget = controller.build()
    global _PKG_ITEM
    _PKG_ITEM = controller.item_type
    return widget
