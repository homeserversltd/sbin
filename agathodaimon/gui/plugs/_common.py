"""Shared helpers for appliance settings plugs."""
from __future__ import annotations

import configparser
import json
import math
import os
import subprocess
import threading
import uuid
from http.client import HTTPException
from pathlib import Path
from typing import Any, Callable
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._caduceus_socket import open_local_caduceus_connection, request_local_caduceus
from ._common_manager import add_manager_row
from ._common_requests import (
    _caduceus_url,
    CADUCEUS_URL,
    _local_url_override,
    _local_connection,
    _local_request,
    _staff_envelope,
    _HTTPRefusal,
    _request,
    _direct_request,
    _read_gate_status,
    _DOOR_LIST,
    _SETTINGS_TIMEOUTS,
    _settings_request,
    _read_settings,
    _write_settings,
    _signal,
    _refusal_signal,
    _receipt_ok,
    _background,
)
from ._common_slider import _SLIDER_WRITE_INTERVAL_US, _SLIDER_SETTLE_MS, _LiveSlider
from ._common_values import (
    _read,
    _ini,
    _json,
    _command,
    _bool,
    _number,
    _SWAY_ONLY_SIGNALS,
    _SWAY_ONLY_REASON,
    _LOST_REPLY_RECHECK_MS,
    _UNCONFIRMED,
)
from ._common_widgets import (
    _row,
    _missing,
    _page,
    _group,
    _disabled,
    _inside,
    _focus,
    _move_setting_row,
    _connect_row_navigation,
    _children_of_type,
    _spin_keyboard,
    _combo_search,
)
from ._settings_controller import SettingsWidgetController


def build_settings_widget(plug: dict[str, Any], family: str, group_title: str, specs: list[dict[str, Any]], *, required_route: str | None = None, mutation_method: str = "PATCH", page: Any = None, on_read: Callable[[dict[str, Any]], None] | None = None, advanced_title: str = "Advanced", advanced_subtitle: str = "", group_description: Callable[[dict[str, Any]], str] | None = None) -> Any:
    """Build one receipt-backed settings pane over its admitted service route."""
    return SettingsWidgetController().build(
        plug, family, group_title, specs, required_route=required_route,
        mutation_method=mutation_method, page=page, on_read=on_read,
        advanced_title=advanced_title, advanced_subtitle=advanced_subtitle,
        group_description=group_description,
    )
