"""Clock requests, value parsing and writes that can outlive a page."""
from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, NamedTuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from . import _common

PLUG = {"id": "date-time", "title": "Date & Time", "icon": "preferences-system-time-symbolic", "order": 100, "parent": None}
_READ_PATH = "/api/v1/settings/datetime/read"
_SET_PATH = "/api/v1/settings/datetime/set"
_CLOCK_LABELS = {"24h": "24-hour", "12h": "12-hour"}
_WALL_TIME = "%Y-%m-%d %H:%M"
_WALL_SHAPE = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}"
_AUTOMATIC_TIME_ON = "unsupported:automatic-time-on"
_STANDING = {
    "unsupported:homeserver-keeps-house-time": "Your HomeServer keeps the house's time.",
    "unsupported:bar-clock-override-absent": "This device's clock format can't be changed from Settings.",
}
_REFUSALS = {
    **_STANDING,
    _AUTOMATIC_TIME_ON: "The clock wasn't set because automatic date and time was on.",
    "invalid:local_time:nonexistent": "The clocks change then and skip that time.",
    "invalid:local_time:ambiguous": "The clocks change then and repeat that time.",
}
_REFUSED = "The change didn't finish."
_UNCONFIRMED = "Couldn't confirm this change."
_TIME_SET = "Time set."
_HAND_NOTICE_SECONDS = 2 * 60


class _Write(NamedTuple):
    field: str
    value: Any
    label: str
    hand_hint: str | None


class _HeldHandNotice(NamedTuple):
    words: tuple[str, str, bool]
    deadline: float
    expiry_source: int


# The shell builds a new widget on return. The write and probe deadline
# belong to the plug on the GTK thread; only the mapped page listens.
_pending: _Write | None = None
_write_listener: Callable | None = None
_unshown_hand_notice: _HeldHandNotice | None = None
_sync_until = 0.0


def _request(method="GET", payload=None):
    try:
        if method == "PATCH":
            # The door may hold the crossing for 180 seconds.
            reply = _common._settings_request(_SET_PATH, payload if isinstance(payload, dict) else {}, timeout=185)
        else:
            reply = _common._settings_request(_READ_PATH, {})
        return reply if isinstance(reply, dict) else {}
    except Exception:
        # Includes failures reading the body of an HTTP error, not just urlopen.
        return {}


def _choices(options, field):
    entries = options.get(field)
    if not isinstance(entries, list):
        return {}
    return {item["value"]: item["label"] for item in entries
            if isinstance(item, dict) and isinstance(item.get("value"), str)
            and isinstance(item.get("label"), str) and item["value"] and item["label"]
            and (field != "time_format" or item["value"] in _CLOCK_LABELS)}


def _zone(name):
    if isinstance(name, str) and name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return None


def _read_values(reply):
    actual = reply.get("values") if _common._receipt_ok(reply) else None
    if isinstance(actual, dict):
        zone = _zone(actual.get("timezone"))
        if zone is not None or isinstance(actual.get("ntp_enabled"), bool):
            values = dict(actual)
            mode = values.get("time_format")
            if mode is not None and (not isinstance(mode, str) or mode not in _CLOCK_LABELS):
                values.pop("time_format", None)
            for field in ("automatic_timezone", "ntp_enabled", "ntp_synchronized"):
                if not isinstance(values.get(field), bool):
                    values.pop(field, None)
            return values, zone
    return {}, None


def _clock_text(local, mode):
    if mode == "12h":
        return f"{local.hour % 12 or 12:02d}:{local.minute:02d} {'AM' if local.hour < 12 else 'PM'}"
    return local.strftime("%H:%M")


def _wall_text(local, mode):
    return f"{local.date().isoformat()} {_clock_text(local, mode)}"


def _parse_wall(text, mode):
    text = text.strip().upper()
    if not re.fullmatch(_WALL_SHAPE + (r" (AM|PM)" if mode == "12h" else ""), text):
        raise ValueError
    if mode == "12h":
        hour = int(text[11:13])
        if not 1 <= hour <= 12:
            raise ValueError
        hour = hour % 12 + (12 if text.endswith("PM") else 0)
        text = f"{text[:11]}{hour:02d}{text[13:16]}"
    datetime.strptime(text, _WALL_TIME)
    return text


def _sync_status(values, now):
    if values.get("ntp_enabled") is False:
        return "Automatic time is off."
    if values.get("ntp_enabled") is not True:
        return "This device didn't report whether automatic time is on."
    if values.get("ntp_synchronized") is False:
        return "The clock hasn't synchronized yet."
    if values.get("ntp_synchronized") is not True:
        return "This device didn't report its sync status."

    server = values.get("time_server")
    if server == "home.arpa":
        server = "your HomeServer"
    text = f"Synced with {server}" if isinstance(server, str) and server else "Synced"
    last_sync = values.get("last_sync")
    if isinstance(last_sync, str):
        try:
            stamp = datetime.fromisoformat(last_sync)
            if stamp.tzinfo is not None and now >= stamp:
                minutes = int((now - stamp).total_seconds() // 60)
                if minutes >= 1440:
                    days = minutes // 1440
                    age = f"{days} day{'s' if days != 1 else ''} ago"
                elif minutes >= 60:
                    age = f"{minutes // 60} hr ago"
                else:
                    age = f"{minutes} min ago" if minutes else "just now"
                text += f" · {age}"
        except ValueError:
            pass
    return text


def _refusal(receipt):
    # The staff's reason is the refusal to show even when the door adds
    # a familiar signal. A door-only refusal still has its own reason.
    return _common._signal(receipt) or _common._refusal_signal(receipt)


def _write_notice(attempt, patch, values, zone, read_at):
    accepted = _common._receipt_ok(patch)
    signal = "" if accepted else _refusal(patch)
    if not accepted and (patch.get("ok") is False or signal):
        return (_REFUSALS.get(signal, _REFUSED), signal, False), False

    lost_reply = not accepted
    if lost_reply:
        # Only an absent verdict is inferred from the fresh read. The GET has
        # no local_time field; compare native wall time in the reported zone.
        if attempt.field == "local_time":
            accepted = (zone is not None and values.get("ntp_enabled") is False
                        and _wall_text(read_at.astimezone(zone), "24h") == attempt.value)
        else:
            accepted = bool(values) and values.get(attempt.field) == attempt.value
    if not accepted:
        return (_UNCONFIRMED, "", False), lost_reply
    message = _TIME_SET if attempt.field == "local_time" and values.get("ntp_enabled") is not False else "Saved"
    return (message, "", True), lost_reply


def _take_hand_notice(glib):
    global _unshown_hand_notice
    held, _unshown_hand_notice = _unshown_hand_notice, None
    if held is None:
        return None
    glib.source_remove(held.expiry_source)
    # The setting can move wall time itself. Also count time spent suspended.
    if time.clock_gettime(time.CLOCK_BOOTTIME) < held.deadline:
        return held.words
    return None


def _hold_hand_notice(glib, words):
    global _unshown_hand_notice
    _take_hand_notice(glib)
    deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + _HAND_NOTICE_SECONDS

    def expire():
        global _unshown_hand_notice
        _unshown_hand_notice = None
        return glib.SOURCE_REMOVE

    source = glib.timeout_add(_HAND_NOTICE_SECONDS * 1000, expire)
    _unshown_hand_notice = _HeldHandNotice(words, deadline, source)


def _finish_save(glib, attempt, result):
    global _pending, _sync_until
    if _pending is not attempt:
        return False
    _pending = None
    patch, reply, read_at = result or ({}, {}, datetime.now(timezone.utc))
    values, zone = _read_values(reply)
    notice, lost_reply = _write_notice(attempt, patch, values, zone, read_at)
    restart_probe = False
    if attempt.field == "ntp_enabled":
        enabled = values.get("ntp_enabled")
        synced = values.get("ntp_synchronized")
        accepted = _common._receipt_ok(patch)
        # An observed enable can need polling even if the write was refused.
        # An accepted enable can still resume probing once a failed read recovers.
        if (attempt.value is True and enabled is not False and synced is not True
                and (enabled is True or accepted)):
            _sync_until = time.monotonic() + 60
            restart_probe = True
        elif accepted or enabled is False or synced is True:
            _sync_until = 0.0
    if _write_listener is not None:
        _write_listener(attempt.field, reply, notice, lost_reply, restart_probe)
    elif attempt.field == "local_time":
        # Keep only the words. The next visit reads which row they concern.
        _hold_hand_notice(glib, notice)
    return False
