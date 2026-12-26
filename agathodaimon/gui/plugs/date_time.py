"""Date and time settings over the Caduceus datetime door."""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, NamedTuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from . import _common
from ._date_time_clock import (
    PLUG,
    _READ_PATH,
    _SET_PATH,
    _CLOCK_LABELS,
    _WALL_TIME,
    _WALL_SHAPE,
    _AUTOMATIC_TIME_ON,
    _STANDING,
    _REFUSALS,
    _REFUSED,
    _UNCONFIRMED,
    _TIME_SET,
    _HAND_NOTICE_SECONDS,
    _Write,
    _HeldHandNotice,
    _request,
    _choices,
    _zone,
    _read_values,
    _clock_text,
    _wall_text,
    _parse_wall,
    _sync_status,
    _refusal,
    _write_notice,
    _take_hand_notice,
    _hold_hand_notice,
    _finish_save,
)
from ._date_time_controller import DateTimeController
from . import _date_time_clock as _clock


def build_widget():
    return DateTimeController().build()


def __getattr__(name):
    # Observe shared write state at its owner, not a snapshot taken at import.
    if name in {"_pending", "_write_listener", "_unshown_hand_notice", "_sync_until"}:
        return getattr(_clock, name)
    raise AttributeError(name)
