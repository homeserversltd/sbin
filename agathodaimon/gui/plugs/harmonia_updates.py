"""Harmonia Updates plug using the local system service."""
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
from ._harmonia_updates_doors import (
    PLUG,
    STATUS_DOOR,
    TIMER_DOOR,
    TIMER_TOGGLE_DOOR,
    SCHEDULE_DOOR,
    LEDGER_DOOR,
    CHECK_DOOR,
    UPDATE_DOOR,
    MODULES_DOOR,
    MODULE_TOGGLE_DOOR,
    MODULE_MODE_DOOR,
    HISTORY_DOOR,
    HEADLINE_DOOR,
    INTERACTABLES_DOOR,
    INTERACTABLE_RUN_DOOR,
    INTERACTABLE_SILENCE_DOOR,
    INTERACTABLE_UNSILENCE_DOOR,
    STATUS_SCHEMA,
    HISTORY_SCHEMA,
    UPDATE_POLL_MS,
    UPDATE_WATCH_SECONDS,
    _matches_read_schema,
    _attended_request,
    _read_door,
    _update_now,
    _interactable_action,
    _toggle_timer,
    _read_safe_modules,
    _set_safe_mode,
    _is_core_module,
    _toggle_module,
    _has_history,
)
from ._harmonia_updates_format import (
    _text,
    _duration,
    _humanize,
    _receipt_error,
    _parse_finished_at,
    _local_time,
    _WEEKDAYS,
    _parse_calendar,
    _calendar_expression,
    _calendar_label,
    _interactable_time_line,
    _run_sort_key,
    _normalise_history,
    _format_failure_copy_text,
)
from ._harmonia_updates_controller import HarmoniaUpdatesController


def build_widget() -> Any:
    return HarmoniaUpdatesController().build()
