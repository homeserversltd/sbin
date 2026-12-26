"""Update calendar, run history and receipt formatting."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from ._common import _refusal_signal

def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _duration(milliseconds: int) -> str:
    seconds = round(milliseconds / 1000)
    if seconds < 60:
        return f"{max(seconds, 1)} s" if milliseconds else "0 s"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"


def _humanize(identifier: str) -> str:
    words = [word for word in re.split(r"[-_]+", identifier) if word]
    return " ".join(word[:1].upper() + word[1:] for word in words) or identifier


def _receipt_error(receipt: Any, fallback: str) -> str:
    if isinstance(receipt, dict):
        signal = _text(_refusal_signal(receipt))
        if signal:
            return signal
    return fallback


def _parse_finished_at(value: Any, *, unix_seconds: bool = False) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if unix_seconds and text.isdecimal():
        try:
            return datetime.fromtimestamp(int(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _local_time(value: Any, *, minutes: bool = False, unix_seconds: bool = False) -> str:
    parsed = _parse_finished_at(value, unix_seconds=unix_seconds)
    if parsed is None:
        return "" if minutes else "Time unavailable"
    if minutes:
        try:
            return parsed.astimezone().strftime("%Y-%m-%d %H:%M")
        except (OverflowError, OSError, ValueError):
            return ""
    local = parsed.astimezone()
    rendered = local.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    return rendered or local.isoformat(timespec="seconds")


_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _parse_calendar(value: str) -> tuple[int, int, int, int, int] | None:
    if value == "hourly":
        return 0, 0, 1, 3, 0
    match = re.fullmatch(r"(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?\*-\*-(\*|\d{2}) (\d{2}):(\d{2}):00", value)
    if not match:
        return None
    weekday, day, hour, minute = match.groups()
    hour, minute = int(hour), int(minute)
    if hour > 23 or minute > 59 or (weekday and day != "*"):
        return None
    if weekday:
        return 2, [name[:3] for name in _WEEKDAYS].index(weekday), 1, hour, minute
    if day == "*":
        return 1, 0, 1, hour, minute
    day_number = int(day)
    return (3, 0, day_number, hour, minute) if 1 <= day_number <= 28 else None


def _calendar_expression(preset: int, weekday: int, day: int, hour: int, minute: int) -> str:
    time = f"{hour:02d}:{minute:02d}:00"
    if preset == 0:
        return "hourly"
    if preset == 1:
        return f"*-*-* {time}"
    if preset == 2:
        return f"{_WEEKDAYS[weekday][:3]} *-*-* {time}"
    return f"*-*-{day:02d} {time}"


def _calendar_label(value: str) -> str:
    parsed = _parse_calendar(value)
    if parsed is None:
        return value
    preset, weekday, day, hour, minute = parsed
    time = f"{hour:02d}:{minute:02d}"
    if preset == 0:
        return "Every hour"
    if preset == 1:
        return f"Every day at {time}"
    if preset == 2:
        return f"Every {_WEEKDAYS[weekday]} at {time}"
    return f"Monthly on day {day} at {time}"


def _interactable_time_line(item: dict[str, Any]) -> str:
    changed = _local_time(item.get("reference_changed_at"), minutes=True)
    seen = _local_time(item.get("created_at"), minutes=True, unix_seconds=True)
    parts = [f"Changed by HomeServer {changed}"] if changed else []
    if seen and seen != changed:
        parts.append(f"Seen here {seen}")
    return " · ".join(parts)


def _run_sort_key(run: dict[str, Any]) -> tuple[int, float]:
    parsed = _parse_finished_at(run.get("finished_at"))
    if parsed is None:
        return (1, 0.0)
    return (0, -parsed.timestamp())


def _normalise_history(runs: list[Any]) -> list[dict[str, Any]] | None:
    normalized: list[dict[str, Any]] = []
    for item in runs:
        if not isinstance(item, dict):
            return None
        if not isinstance(item.get("run_id"), str):
            return None
        finished_at = item.get("finished_at")
        outcome = item.get("outcome")
        duration = item.get("duration_ms")
        module_count = item.get("module_count")
        updated_count = item.get("updated_count")
        updated = item.get("updated", [])
        updated_more = item.get("updated_more", 0)
        raw_failures = item.get("failures")
        if finished_at is not None and not isinstance(finished_at, str):
            return None
        if outcome not in (None, "ok", "failed"):
            return None
        if duration is not None and (type(duration) is not int or duration < 0):
            return None
        if module_count is not None and (type(module_count) is not int or module_count < 0):
            return None
        if updated_count is not None and (type(updated_count) is not int or updated_count < 0):
            return None
        if not isinstance(updated, list) or any(not isinstance(module, str) for module in updated):
            return None
        if type(updated_more) is not int or updated_more < 0:
            return None
        if not isinstance(raw_failures, list):
            return None
        failures: list[dict[str, str | None]] = []
        for failure in raw_failures:
            if not isinstance(failure, dict):
                return None
            module = failure.get("module")
            signal = failure.get("signal")
            if not isinstance(module, str) or not isinstance(signal, str):
                return None
            failures.append({
                "module": module, "signal": signal,
                "summary": _text(failure.get("summary")) or None,
                "detail": _text(failure.get("detail")) or None,
            })
        normalized.append(
            {
                "run_id": item["run_id"],
                "finished_at": finished_at,
                "outcome": outcome,
                "duration_ms": duration,
                "module_count": module_count,
                "updated_count": updated_count,
                "updated": updated,
                "updated_more": updated_more,
                "failures": failures,
            }
        )
    normalized.sort(key=_run_sort_key)
    return normalized


def _format_failure_copy_text(finished_at: Any, failure: dict[str, Any]) -> str:
    lines = []
    if timestamp := _text(finished_at):
        lines.append(f"Finished at: {timestamp}")
    lines.append(f"Module: {failure['module']}")
    if summary := _text(failure.get("summary")):
        lines.append(f"Summary: {summary}")
    if detail := _text(failure.get("detail")):
        lines.append(f"Detail: {detail}")
    lines.append(f"Signal: {failure['signal']}")
    return "\n".join(lines)
