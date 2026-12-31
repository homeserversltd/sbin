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
_SETTINGS_SUBJECTS = {
    "settings-display": "Display settings",
    "settings-appearance": "Appearance settings",
    "settings-sound": "Sound settings",
    "settings-keyboard": "Keyboard settings",
    "settings-input": "Keyboard and mouse settings",
    "settings-energy": "Energy settings",
    "settings-datetime": "Date and time settings",
    "settings-region": "Region settings",
    "settings-notifications": "Notification settings",
    "settings-shortcuts": "Keyboard shortcuts",
    "shortcuts": "Keyboard shortcuts",
    "settings-default-apps": "Default apps",
    "default-apps": "Default apps",
    "update-module-mode": "Automatic update settings",
}
_PACKAGE_ACTIONS = {"install": "installed", "remove": "removed", "update": "updated"}
_KEY_TITLES = {
    "admin-password": ("Admin password updated", "Admin password could not be updated"),
    "newkey": ("Encryption key created", "Encryption key could not be created"),
    "secret-put": ("Saved key updated", "Saved key could not be updated"),
    "secret-delete": ("Saved key removed", "Saved key could not be removed"),
}
_STARTUP_DEVICES = {"screen/screen-followed": "Display", "screen/sound-followed": "Audio"}
_PLAIN_WORDS = {
    "agathodaimon": "appliance", "caduceus": "appliance", "exousia": "access",
    "harmonia": "automatic updates", "keyman": "keys", "pid2": "startup",
    "rebis": "network privacy", "sbin": "appliance", "tailscaled": "Tailscale",
    "ssh": "SSH", "usb": "USB", "vpn": "VPN",
}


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


def _text(row: dict, key: str) -> str:
    value = row.get(key)
    return value.strip() if isinstance(value, str) else ""


def waiting(row: dict) -> bool:
    return (row.get("organ") == "pid2" and _text(row, "outcome").lower() == "waiting"
            and row.get("trouble") is not True)


def failed(row: dict) -> bool:
    if waiting(row):
        return False
    outcome = _text(row, "outcome").lower()
    return (
        row.get("trouble") is True or row.get("ok") is False
        or outcome in ("failed", "failure", "error", "refused", "denied")
        or (row.get("organ") == "pid2" and outcome == "held")
    )


def _humanize(value: str) -> str:
    # Keep internal names out of titles, even when they arrive in an unknown target.
    value = re.sub("hyalos", "activity log", value, flags=re.IGNORECASE)
    words = []
    for word in re.findall(r"[^\W_]+", value):
        plain = _PLAIN_WORDS.get(word.lower(), word.lower())
        if not words or plain != words[-1]:
            words.append(plain)
    return " ".join(words)


def _sbin_title(verb: str, target: str, bad: bool) -> str:
    if subject := _SETTINGS_SUBJECTS.get(verb):
        return f"{subject} could not be updated" if bad else f"{subject} updated"
    if verb == "backup-drive-ask":
        return "Backup drive request could not be sent" if bad else "Backup drive requested"
    action = re.sub(r"^packages?[-./]", "", verb)
    if action != verb or re.match(r"^packages?(?:$|[-./])", target):
        if result := _PACKAGE_ACTIONS.get(action):
            return f"Software could not be {result}" if bad else f"Software {result}"
    if verb in ("chord", "config-set") or verb.startswith("unit-"):
        if target == "settings.ssh.on":
            return "Remote access (SSH) could not be turned on" if bad else "Remote access (SSH) turned on"
        if target == "settings.ssh.off":
            return "Remote access (SSH) could not be turned off" if bad else "Remote access (SSH) turned off"
        if target.startswith("network.tailscaled.enable"):
            return "Tailscale could not be enabled" if bad else "Tailscale enabled"
        if target.startswith("network.tailscaled.disable"):
            return "Tailscale could not be disabled" if bad else "Tailscale disabled"
    return ""


def _pid2_title(row: dict, target: str, bad: bool) -> str:
    if device := _STARTUP_DEVICES.get(target):
        if bad:
            return f"{device} startup held"
        if waiting(row):
            return f"Waiting for {device.lower()} at startup"
        if _text(row, "outcome").lower() == "done":
            return f"{device} ready"
    subject = _humanize(re.sub(r"[-_](?:followed|observed)$", "", target)) or "startup task"
    label = subject[:1].upper() + subject[1:]
    if bad:
        return f"{label} held"
    if waiting(row):
        return f"Waiting for {subject}"
    if _text(row, "outcome").lower() == "done":
        return f"{label} ready"
    return f"{label} status changed"


def event_title(row: dict) -> str:
    organ, verb, target = (_text(row, key) for key in ("organ", "verb", "target"))
    signal = _text(row, "signal")
    bad = failed(row)
    if organ == "sbin" and (title := _sbin_title(verb, target, bad)):
        return title
    if organ == "caduceus-attendance" and verb == "open":
        if "pin-wrong" in signal:
            return "Incorrect PIN entered"
        return "Access request denied" if bad else "Unlocked with PIN"
    if organ == "caduceus":
        if verb == "set" and target == "global.admin.pin":
            return "Household PIN could not be changed" if bad else "Household PIN changed"
        if verb == "set" and target.startswith("hyalos/level/"):
            return "The recording detail could not be changed." if bad else "The recording detail was changed."
        if verb == "remove" and target.startswith("hyalos/"):
            return "The activity log could not be cleared." if bad else "The activity log was cleared."
    if organ == "harmonia" and (verb in ("harmonia.run_profile", "harmonia.run_profile.v1", "run")
                                or (not verb and row.get("kind") == "run")):
        if _text(row, "outcome").lower() == "refused":
            return "The update request was declined"
        return "Automatic update had a problem" if bad else "Automatic update finished"
    if organ == "keyman" and verb in _KEY_TITLES:
        return _KEY_TITLES[verb][bad]
    if organ == "box-sync":
        if verb == "link" and "pin-required" in signal:
            return "Backup sync needs PIN"
        return "Backup sync had a problem" if bad else "Backup sync updated"
    if organ == "rebis":
        return "Network privacy had a problem" if bad else "Network privacy posture changed"
    if organ == "pid2" and verb in ("line", "routine"):
        return _pid2_title(row, target or _text(row, "routine"), bad)

    detail = _humanize(target) or _humanize(verb)
    if detail:
        return f"Problem with {detail}." if bad else f"Activity recorded: {detail}."
    match row.get("kind"):
        case "access":
            return "An access request was denied." if bad else "An access request was recorded."
        case "change":
            return "A change could not be made." if bad else "A change was recorded."
        case "state":
            return "A problem was recorded." if bad else "A status change was recorded."
        case "run" | "step":
            return "A task had a problem." if bad else "A task finished."
        case "fault":
            return "A problem was recorded."
        case _:
            return "A problem was recorded." if bad else "An event was recorded."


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