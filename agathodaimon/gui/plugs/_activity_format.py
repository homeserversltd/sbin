"""Household-facing copy and the disclosed fields of a Hyalos event."""
from datetime import datetime
import re

LEVELS = {
    1: ("1 · Basic", "The default. Records important changes and problems with minimal drive writes."),
    2: ("2 · Standard", "Also records more sign-ins and changes in status."),
    3: ("3 · Detailed", "Keeps more history for updates and regular tasks."),
    4: ("4 · Verbose", "Records extra detail for troubleshooting and writes more to the drive."),
    5: ("5 · Everything", "Records individual steps and writes the most to the drive."),
}
DAY_BUCKETS = ("Today", "Yesterday", "Earlier")
_ACTORS = {
    "caduceus-attendance": "Appliance", "caduceus": "Appliance",
    "agathodaimon": "Appliance", "sbin": "Appliance", "pid2": "Appliance",
    "harmonia": "Automatic updates", "keyman": "Keys", "rebis": "Network privacy",
    "coronatio": "HomeServer", "noesis": "HomeSI", "owner": "You", "user": "You",
}


def actor_name(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        return "Appliance"
    name = value.strip().lower()
    plain = " ".join(re.split(r"[\s._:/-]+", name)).strip().capitalize()
    return _ACTORS.get(name, plain or "Appliance")


def _local_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone()
    except (ValueError, OverflowError, OSError):
        return None


def _day_bucket(stamp: datetime | None, now: datetime) -> str:
    if stamp is not None:
        days = (now.date() - stamp.date()).days
        if days == 0:
            return "Today"
        if days == 1:
            return "Yesterday"
    return "Earlier"


def day_bucket(value: object, now: datetime | None = None) -> str:
    return _day_bucket(_local_time(value), (now or datetime.now()).astimezone())


def timestamp_label(value: object, now: datetime | None = None) -> str:
    stamp = _local_time(value)
    if stamp is None:
        return "Time unavailable"
    now = (now or datetime.now()).astimezone()
    bucket = _day_bucket(stamp, now)
    if bucket == "Earlier":
        bucket = f"{stamp:%b} {stamp.day}" + (f", {stamp.year}" if stamp.year != now.year else "")
    clock = stamp.strftime("%I:%M %p").lstrip("0")
    return f"{bucket}, {clock}"


def format_duration(milliseconds: object) -> str:
    if type(milliseconds) is not int or milliseconds < 0:
        return ""
    if milliseconds < 1000:
        return "under a second"
    minutes, seconds = divmod(milliseconds // 1000, 60)
    return f"{minutes} min {seconds} s" if minutes else f"{seconds} s"


def failed(row: dict) -> bool:
    outcome = row.get("outcome")
    return row.get("trouble") is True or row.get("ok") is False or (
        isinstance(outcome, str) and outcome.lower() in ("failed", "failure", "error", "refused", "denied")
    )


def event_title(row: dict) -> str:
    organ, verb, target = (row.get(key) for key in ("organ", "verb", "target"))
    actor = actor_name(row.get("who") or organ)
    bad = failed(row)
    if organ == "caduceus" and verb == "remove" and isinstance(target, str) and target.startswith("hyalos/"):
        return "The activity log was cleared."
    if organ == "caduceus" and verb == "set" and isinstance(target, str) and target.startswith("hyalos/level/"):
        return "The recording detail could not be changed." if bad else "The recording detail was changed."
    if organ == "harmonia" and row.get("kind") == "run":
        return "An automatic update had a problem." if bad else "An automatic update finished."
    match row.get("kind"):
        case "access":
            return "An access request was denied." if bad else "An access request was recorded."
        case "change":
            return f"{actor} could not make a change." if bad else f"{actor} made a change."
        case "state":
            return f"{actor} reported a problem." if bad else f"{actor} reported a status change."
        case "run" | "step":
            return f"{actor} had a problem with a task." if bad else f"{actor} finished a task."
        case "fault":
            return f"{actor} recorded a fault."
        case _:
            return f"{actor} reported a problem." if bad else f"{actor} recorded an event."


def _field(value: object) -> str:
    return " ".join(value.split()) if isinstance(value, str) else str(value) if type(value) is int else ""


def technical_summary(row: dict) -> str:
    event_id = _field(row.get("id"))
    return " · ".join(filter(None, (
        f"Event #{event_id}" if event_id else "",
        *(_field(row.get(key)) for key in ("organ", "verb", "signal")),
    )))


def copy_text(row: dict) -> str:
    fields = ("at", "kind", "organ", "who", "verb", "target", "outcome", "signal", "duration_ms")
    lines = [technical_summary(row)]
    lines.extend(f"{key}: {value}" for key in fields if (value := _field(row.get(key))))
    return "\n".join(filter(None, lines))