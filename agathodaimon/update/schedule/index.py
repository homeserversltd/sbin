"""Observe or set the household Harmonia update cadence."""
import json
import os
from pathlib import Path
import re
import stat

from agathodaimon import _deed, _envelope
from agathodaimon._nidus.json_splice import JsonSpliceError, insert_member, load, object_members
from agathodaimon._nidus.lock import household_config_held
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.write import atomic_replace
from agathodaimon._nidus.receipt_fields import nullable_signal

_PREFIX = "agathodaimon-update-schedule-"
_KEYWORDS = {"hourly", "daily", "weekly", "monthly", "quarterly", "yearly", "annually"}
_MINUTE = re.compile(r"\*:[0-5]?[0-9](?:/[1-9][0-9]*)?")
_DATE_ATOM = r"[0-9*.,~+]+"
_DATE = re.compile(rf"{_DATE_ATOM}-{_DATE_ATOM}-{_DATE_ATOM}")
_TIME_ATOM = r"[0-9*.,~+-]+"
_TIME = re.compile(rf"{_TIME_ATOM}:{_TIME_ATOM}(?::{_TIME_ATOM})?")
_WEEKDAY = re.compile(r"[a-zA-Z0-9*.,~+-]+")
_ASCII_CALENDAR = re.compile(r"[\x20-\x7e\t]+")
_SPACE = re.compile(r"[ \t]+")

TIMER_TEMPLATE = """[Unit]
Description=Run Harmonia selected-profile convergence on schedule

[Timer]
OnBootSec=2min
OnCalendar={calendar}
AccuracySec=30s
Persistent=true
Unit=harmonia.service

[Install]
WantedBy=timers.target
"""


class Refusal(ValueError):
    pass


def _valid_calendar(value):
    # Match Harmonia's lexical grammar, not systemd's wider calendar parser.
    if (not isinstance(value, str) or value.strip() != value
            or not _ASCII_CALENDAR.fullmatch(value)):
        return False
    if value in _KEYWORDS or _MINUTE.fullmatch(value):
        return True
    fields = _SPACE.split(value)
    if len(fields) == 3 and _WEEKDAY.fullmatch(fields[0]):
        fields = fields[1:]
    return len(fields) == 2 and bool(_DATE.fullmatch(fields[0]) and _TIME.fullmatch(fields[1]))


def _requested_calendar():
    try:
        request = _envelope.read()
    except (_envelope.EnvelopeError, UnicodeError, RecursionError) as error:
        raise Refusal(_PREFIX + "arguments-invalid") from error
    payload = request.value.get("payload") if request.envelope else request.value
    if payload is None:
        return None
    if not isinstance(payload, dict):
        raise Refusal(_PREFIX + "arguments-invalid")
    calendar = payload.get("calendar")
    if calendar is not None:
        if not isinstance(calendar, str):
            raise Refusal(_PREFIX + "arguments-invalid")
        if not _valid_calendar(calendar):
            raise Refusal(_PREFIX + "calendar-invalid")
    return calendar


def _read_config(path):
    try:
        raw = path.read_bytes().decode("utf-8")
    except FileNotFoundError as error:
        raise Refusal(_PREFIX + "config-missing") from error
    section = load(raw).get("harmonia", {})
    if not isinstance(section, dict):
        raise Refusal(_PREFIX + "harmonia-not-object")
    return raw, section


def _observe(path, result):
    _, section = _read_config(path)
    if "update_interval" not in section:
        result.update(calendar="hourly", source="default")
    else:
        calendar = section["update_interval"]
        if not _valid_calendar(calendar):
            raise Refusal(_PREFIX + "interval-invalid")
        result.update(calendar=calendar, source="declared")


def _splice(raw, calendar):
    begin, end, members = object_members(raw)
    if "harmonia" not in members:
        return insert_member(raw, begin, end, "harmonia", json.dumps({"update_interval": calendar}))
    begin, end, members = object_members(raw, members["harmonia"][0])
    rendered = json.dumps(calendar)
    if "update_interval" not in members:
        return insert_member(raw, begin, end, "update_interval", rendered)
    left, right = members["update_interval"]
    return raw[:left] + rendered + raw[right:]


def _set(path, calendar, result):
    with household_config_held():
        raw, section = _read_config(path)
        fixture = os.environ.get("HARMONIA_TEST_SYSTEMD_ROOT")
        timer_path = Path("/etc/systemd/system" if fixture is None else fixture) / "harmonia.timer"
        timer = TIMER_TEMPLATE.format(calendar=calendar).encode("utf-8")
        try:
            previous_timer = timer_path.read_bytes()
        except FileNotFoundError:
            previous_timer = None

        if section.get("update_interval") != calendar:
            candidate = _splice(raw, calendar).encode("utf-8")
            metadata = path.stat()
            owner = (metadata.st_uid, metadata.st_gid) if os.geteuid() == 0 else None
            atomic_replace(path, candidate, mode=stat.S_IMODE(metadata.st_mode), owner=owner, prefix=".config.")
            result.update(changed=True, mutation_performed=True)
        result.update(calendar=calendar, source="declared")
        if previous_timer == timer:
            return

        atomic_replace(timer_path, timer, mode=0o644)
        result.update(timer_updated=True, changed=True, mutation_performed=True)
        if fixture is None:
            try:
                reload = systemctl("daemon-reload")
            except (OSError, UnicodeError) as error:
                raise Refusal(_PREFIX + "timer-reload-failed") from error
            if reload.returncode != 0:
                raise Refusal(_PREFIX + "timer-reload-failed")


def main(argv=None):
    del argv
    result = dict(calendar=None, source=None, timer_updated=False, changed=False,
                  mutation_performed=False, exceptionType="")
    try:
        calendar = _requested_calendar()
        path = appliance_runtime_path("config")
        if calendar is None:
            _observe(path, result)
        else:
            _set(path, calendar, result)
    except JsonSpliceError as error:
        suffix = "config-not-object" if str(error) == "json-splice-not-object" else "config-invalid"
        signal = _PREFIX + suffix
    except RecursionError:
        signal = _PREFIX + "config-invalid"
    except (OSError, UnicodeError, Refusal) as error:
        signal = str(error)
    else:
        signal = "none"

    ok = signal == "none"
    if result["mutation_performed"]:
        _deed.send("sbin", "update-schedule", ok, target="harmonia.timer",
                   outcome="changed" if ok else None, signal=signal)
    result.update(ok=ok, first_missing_signal=nullable_signal(signal))
    print(json.dumps(result, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
