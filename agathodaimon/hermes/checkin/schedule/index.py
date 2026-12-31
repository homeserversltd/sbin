"""Read or configure the household's single proactive Hermes check-in."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import uuid

from agathodaimon import _envelope
from agathodaimon._nidus.lock import flock_fd
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.run import run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon.hermes.matrix import _common as matrix
from agathodaimon.hermes.model import _common as model
from agathodaimon._nidus.receipt_fields import nullable_signal

_NAME = "homesi-proactive-checkin"
_PROMPT = (
    "Perform a quiet check-in for the household. Review what is available and contact "
    "the household only when something genuinely needs attention. Do not invent issues "
    "or send a routine greeting. If nothing needs attention, respond with exactly "
    "[SILENT] and nothing else."
)
_FIELDS = ("enabled", "frequency", "time", "days", "day_of_month")
_OBSERVATIONS = (*_FIELDS, "cron_expr", "next_run_at", "matrix_ready")
_TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]\Z")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_ERRORS = (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError)


def _receipt():
    return dict.fromkeys(_OBSERVATIONS) | dict(ok=False, mutation_performed=False,
                                              first_missing_signal=None)


def _schedule(payload):
    frequency = payload.get("frequency")
    clock = payload.get("time")
    frequency = "daily" if frequency is None else frequency
    clock = "09:00" if clock is None else clock
    days = payload.get("days")
    dom = payload.get("day_of_month")
    if frequency not in ("daily", "weekdays", "weekly", "monthly"):
        raise ValueError("invalid frequency")
    if not isinstance(clock, str) or _TIME.fullmatch(clock) is None:
        raise ValueError("invalid time")
    if days is not None and (not isinstance(days, list) or any(
            type(day) is not int or not 0 <= day <= 6 for day in days)
            or len(set(days)) != len(days)):
        raise ValueError("invalid days")
    if dom is not None and (type(dom) is not int or not 1 <= dom <= 28):
        raise ValueError("invalid day of month")
    minute, hour = (int(value) for value in clock.split(":")[::-1])
    if frequency == "weekly":
        if not days:
            raise ValueError("weekly days required")
        expression = f"{minute} {hour} * * {','.join(str(day) for day in sorted(days))}"
    elif frequency == "monthly":
        expression = f"{minute} {hour} {dom if dom is not None else 1} * *"
    else:
        expression = f"{minute} {hour} * * {'1-5' if frequency == 'weekdays' else '*'}"
    return expression


def _parse_schedule(expression):
    if not isinstance(expression, str):
        raise ValueError("invalid stored schedule")
    parts = expression.split()
    if len(parts) != 5 or any(re.fullmatch(r"[0-9]+", value) is None for value in parts[:2]):
        raise ValueError("invalid stored schedule")
    minute, hour = map(int, parts[:2])
    if not 0 <= minute <= 59 or not 0 <= hour <= 23 or parts[3] != "*":
        raise ValueError("invalid stored schedule")
    day, weekday = parts[2], parts[4]
    frequency, days, dom = None, None, None
    if day == "*" and weekday == "*":
        frequency = "daily"
    elif day == "*" and weekday == "1-5":
        frequency = "weekdays"
    elif day == "*" and re.fullmatch(r"[0-6](?:,[0-6])*", weekday):
        days = [int(value) for value in weekday.split(",")]
        if days != sorted(set(days)):
            raise ValueError("invalid stored days")
        frequency = "weekly"
    elif weekday == "*" and re.fullmatch(r"[0-9]+", day) and 1 <= int(day) <= 28:
        frequency, dom = "monthly", int(day)
    else:
        raise ValueError("invalid stored schedule")
    return dict(frequency=frequency, time=f"{hour:02d}:{minute:02d}", days=days,
                day_of_month=dom, cron_expr=expression)


def _read_store(directory):
    if directory is None:
        return {"jobs": []}
    try:
        fd = os.open("jobs.json", os.O_RDONLY | _FILE_FLAGS, dir_fd=directory)
    except FileNotFoundError:
        return {"jobs": []}
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("invalid jobs file")
        data = json.load(source)
    if not isinstance(data, dict) or not isinstance(data.get("jobs", []), list):
        raise ValueError("invalid jobs store")
    if any(not isinstance(job, dict) for job in data.get("jobs", [])):
        raise ValueError("invalid job")
    return data


def _managed(store):
    matches = [job for job in store.get("jobs", []) if job.get("name") == _NAME]
    if len(matches) > 1:
        raise ValueError("duplicate managed job")
    return matches[0] if matches else None


def _observe(receipt, store):
    job = _managed(store)
    if job is None:
        receipt.update(enabled=False, frequency=None, time=None, days=None,
                       day_of_month=None, cron_expr=None, next_run_at=None)
        return
    schedule = job.get("schedule")
    if not isinstance(schedule, dict) or schedule.get("kind") != "cron":
        raise ValueError("invalid managed schedule")
    if type(job.get("enabled")) is not bool:
        raise ValueError("invalid managed enabled state")
    next_run = job.get("next_run_at")
    if next_run is not None and not isinstance(next_run, str):
        raise ValueError("invalid next run")
    receipt.update(_parse_schedule(schedule.get("expr")))
    receipt.update(enabled=job["enabled"], next_run_at=next_run)


def _next_run(target_root, expression):
    # Ask the installed Hermes scheduler so the same profile timezone and DST
    # semantics govern both the initial fire and later scheduler advances.
    program = ("import sys; sys.path.insert(0,sys.argv[1]); "
               "from cron.jobs import compute_next_run; "
               "print(compute_next_run({'kind':'cron','expr':sys.argv[2]}) or '')")
    home = target_root / "home/hermes"
    owner = _owner(target_root)
    switch = owner is not None and (os.geteuid(), os.getegid()) != owner
    result = run([str(target_root / "opt/hermes/venv/bin/python"), "-I", "-B", "-c", program,
                  str(target_root / "opt/hermes/hermes-agent"), expression],
                 input="", timeout=10, kill_group=True, discard_stderr=True,
                 user=owner[0] if switch else None, group=owner[1] if switch else None,
                 extra_groups=[] if switch else None,
                 env={"HOME": str(home), "HERMES_HOME": str(home / ".hermes"),
                      "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    value = result.stdout.strip() if result.returncode == 0 else ""
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("unavailable next run")
    return value


def _owner(target_root):
    if target_root == Path("/") and os.geteuid() == 0:
        return pwd.getpwnam("hermes").pw_uid, grp.getgrnam("hermes").gr_gid
    return None


def _secure(fd, mode, owner, receipt):
    info = os.fstat(fd)
    if owner is not None and (info.st_uid, info.st_gid) != owner:
        os.fchown(fd, *owner)
        receipt["mutation_performed"] = True
    if owner is not None and stat.S_IMODE(info.st_mode) != mode:
        os.fchmod(fd, mode)
        receipt["mutation_performed"] = True


@contextmanager
def _cron_directory(home, *, create, receipt, owner):
    try:
        directory = os.open("cron", _DIR_FLAGS, dir_fd=home)
    except FileNotFoundError:
        if not create:
            yield None
            return
        try:
            os.mkdir("cron", 0o700, dir_fd=home)
            receipt["mutation_performed"] = True
        except FileExistsError:
            pass
        directory = os.open("cron", _DIR_FLAGS, dir_fd=home)
    try:
        if create:
            _secure(directory, 0o700, owner, receipt)
        yield directory
    finally:
        os.close(directory)


@contextmanager
def _locked_store(directory, owner, receipt):
    try:
        lock = os.open(".jobs.lock", os.O_RDWR | os.O_CREAT | os.O_EXCL | _FILE_FLAGS,
                       0o600, dir_fd=directory)
        receipt["mutation_performed"] = True
    except FileExistsError:
        lock = os.open(".jobs.lock", os.O_RDWR | _FILE_FLAGS, dir_fd=directory)
    try:
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("invalid jobs lock")
        _secure(lock, 0o600, owner, receipt)
        with flock_fd(lock, blocking=False):
            yield
    finally:
        os.close(lock)


def _job(target_root, existing, expression, jobs):
    job = dict(existing or {})
    prior_schedule = job.get("schedule")
    try:
        next_run_valid = datetime.fromisoformat(job.get("next_run_at", "")).utcoffset() is not None
    except (TypeError, ValueError):
        next_run_valid = False
    same_schedule = (isinstance(prior_schedule, dict) and prior_schedule.get("kind") == "cron"
                     and prior_schedule.get("expr") == expression and job.get("enabled") is True
                     and job.get("state") == "scheduled" and next_run_valid
                     and not job.get("timezone"))
    if not isinstance(job.get("id"), str) or not job["id"]:
        used = {item.get("id") for item in jobs if isinstance(item.get("id"), str)}
        while not job.get("id") or job["id"] in used:
            job["id"] = uuid.uuid4().hex[:12]
    elif (job["id"] != job["id"].strip() or job["id"] in (".", "..")
          or any(character in job["id"] for character in ("/", "\\", "\x00"))
          or any(item is not existing and item.get("id") == job["id"] for item in jobs)):
        raise ValueError("invalid managed job id")
    if not isinstance(job.get("created_at"), str) or not job["created_at"]:
        job["created_at"] = datetime.now(timezone.utc).isoformat()
    repeat = job.get("repeat") if isinstance(job.get("repeat"), dict) else {}
    completed = repeat.get("completed")
    job.update(name=_NAME, prompt=_PROMPT,
               schedule={"kind": "cron", "expr": expression, "display": expression},
               schedule_display=expression, deliver="matrix", failure_deliver="local",
               wrap_response=False, catch_up=False, context_from=["self"],
               enabled=True, state="scheduled", paused_at=None, paused_reason=None,
               repeat={"times": None, "completed": completed if type(completed) is int and completed >= 0 else 0},
               script=None, no_agent=False, monitor_script=None, monitor_url=None,
               skills=[], skill=None, timezone=None)
    if not same_schedule:
        job["next_run_at"] = _next_run(target_root, expression)
    return job


def _update(target_root, home, enabled, expression, receipt):
    owner = _owner(target_root)
    with _cron_directory(home, create=True, receipt=receipt, owner=owner) as directory:
        with _locked_store(directory, owner, receipt):
            store = _read_store(directory)
            previous = _managed(store)
            jobs = store.get("jobs", [])
            if enabled:
                job = _job(target_root, previous, expression, jobs)
                if previous != job:
                    jobs = [job if item is previous else item for item in jobs] if previous else [*jobs, job]
            elif previous is not None:
                jobs = [item for item in jobs if item is not previous]
            if (enabled and previous != job) or (not enabled and previous is not None):
                store["jobs"] = jobs
                data = (json.dumps(store, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                # A rename can have succeeded even if the directory fsync fails.
                receipt["mutation_performed"] = True
                atomic_replace_at(directory, "jobs.json", data, 0o600, owner, fsync_dir=True)
            elif owner is not None:
                try:
                    info = os.stat("jobs.json", dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    info = None
                if info is not None and (stat.S_IMODE(info.st_mode) != 0o600
                                         or (info.st_uid, info.st_gid) != owner):
                    store["jobs"] = jobs
                    data = (json.dumps(store, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    receipt["mutation_performed"] = True
                    atomic_replace_at(directory, "jobs.json", data, 0o600, owner, fsync_dir=True)
            _observe(receipt, _read_store(directory))


def main(arguments=None):
    receipt = _receipt()
    try:
        payload = _envelope.read(known_fields=_FIELDS, quiet_on_tty=True).payload
        enabled = payload.get("enabled")
        if enabled is not None and type(enabled) is not bool:
            raise ValueError("invalid enabled")
        expression = _schedule(payload) if enabled is True else None
    except (_envelope.EnvelopeError, ValueError, TypeError, RecursionError):
        return emit(dict(receipt, first_missing_signal="hermes-checkin-invalid-schedule"))

    try:
        target_root = model.root()
        with model._hermes_home(target_root, shared=True) as home:
            if home is None:
                return emit(dict(receipt, first_missing_signal="hermes-checkin-hermes-absent"))
        try:
            receipt["matrix_ready"] = bool(matrix.read_state(target_root).get("connected"))
        except _ERRORS:
            if enabled is not False:
                raise
        if enabled is True and not receipt["matrix_ready"]:
            return emit(dict(receipt, first_missing_signal="hermes-checkin-matrix-not-configured"))
        with model._hermes_home(target_root, shared=True) as home:
            if home is None:
                return emit(dict(_receipt(), first_missing_signal="hermes-checkin-hermes-absent"))
            if enabled is None:
                with _cron_directory(home, create=False, receipt=receipt, owner=None) as directory:
                    _observe(receipt, _read_store(directory))
            else:
                _update(target_root, home, enabled, expression, receipt)
    except _ERRORS:
        signal = "hermes-checkin-read-failed" if enabled is None else "hermes-checkin-write-failed"
        return emit(dict(receipt, first_missing_signal=nullable_signal(signal)))
    return emit(dict(receipt, ok=True, first_missing_signal=None))


if __name__ == "__main__":
    raise SystemExit(main())
