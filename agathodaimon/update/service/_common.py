"""Shared update timer status and single-command control."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from typing import Any

from agathodaimon import _envelope
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal

TIMER_UNIT = "harmonia.timer"
ENABLED_ZERO_STATES = frozenset(
    {"enabled", "enabled-runtime", "alias", "static", "indirect", "generated", "transient"}
)
ENABLED_POSITIVE_STATES = frozenset(
    {"linked", "linked-runtime", "masked", "masked-runtime", "disabled"}
)
ACTIVE_STATES = {
    "active": 0,
    "reloading": 0,
    "refreshing": 0,
    "inactive": 3,
    "failed": 3,
    "activating": 3,
    "deactivating": 3,
    "maintenance": 3,
}


def _receipt(
    *, timer: str | None = None, enabled: str | None = None,
    active: bool = False, ok: bool = False, output: str = "",
    first_missing_signal: str = "none",
) -> dict[str, Any]:
    return {
        "ok": ok,
        "timer": timer,
        "enabled": enabled,
        "active": active,
        "output": output,
        "first_missing_signal": nullable_signal(first_missing_signal),
    }


def _emit(receipt: dict[str, Any]) -> int:
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1


def _text(value: bytes | str | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    if isinstance(value, str):
        return value.strip()
    return ""


def _record_result(lines: list[str], name: str, result: subprocess.CompletedProcess[bytes]) -> None:
    lines.append(f"{name} exit={result.returncode}")
    stdout = _text(result.stdout)
    stderr = _text(result.stderr)
    if stdout:
        lines.append(f"{name} stdout: {stdout}")
    if stderr:
        lines.append(f"{name} stderr: {stderr}")
    if not stdout and not stderr:
        lines.append(f"{name} output: (empty)")


def _run_systemctl(*args: str) -> subprocess.CompletedProcess[bytes]:
    return systemctl(*args, text=False)


def _first_word(value: bytes | str | None) -> str | None:
    words = _text(value).split()
    return words[0] if words else None


def _observe_enabled(result: subprocess.CompletedProcess[bytes]) -> tuple[str | None, bool]:
    enabled = _first_word(result.stdout)
    if enabled in ENABLED_ZERO_STATES:
        valid = result.returncode == 0
    elif enabled in ENABLED_POSITIVE_STATES:
        valid = result.returncode > 0
    else:
        valid = False
    return enabled, valid


def _observe_active(result: subprocess.CompletedProcess[bytes]) -> tuple[bool, bool]:
    state = _first_word(result.stdout)
    active = state == "active" and result.returncode == ACTIVE_STATES["active"]
    valid = state in ACTIVE_STATES and ACTIVE_STATES[state] == result.returncode
    return active, valid


def _read_payload() -> dict[str, Any] | None:
    # The shared reader requires JSON; an empty stream denotes the empty object.
    original = sys.stdin
    try:
        raw = original.read()
        sys.stdin = io.StringIO(raw if raw else "{}")
        request = _envelope.read()
    except (OSError, _envelope.EnvelopeError, UnicodeError):
        return None
    finally:
        sys.stdin = original
    payload = request.value.get("payload") if request.envelope else request.value
    return payload if isinstance(payload, dict) else None


def run_status() -> int:
    output: list[str] = []
    try:
        cat_result = _run_systemctl("cat", "--", TIMER_UNIT)
    except (OSError, subprocess.SubprocessError) as error:
        output.append(f"cat error: {error}")
        return _emit(_receipt(timer=TIMER_UNIT, output="\n".join(output),
                              first_missing_signal="update-service-systemctl-failed"))
    _record_result(output, "cat", cat_result)
    if cat_result.returncode != 0:
        return _emit(_receipt(timer=TIMER_UNIT, output="\n".join(output),
                              first_missing_signal="update-service-unit-missing"))
    if not _text(cat_result.stdout):
        return _emit(_receipt(timer=TIMER_UNIT, output="\n".join(output),
                              first_missing_signal="update-service-systemctl-failed"))

    enabled: str | None = None
    enabled_valid = False
    active = False
    active_valid = False
    try:
        enabled_result = _run_systemctl("is-enabled", "--", TIMER_UNIT)
    except (OSError, subprocess.SubprocessError) as error:
        output.append(f"is-enabled error: {error}")
    else:
        _record_result(output, "is-enabled", enabled_result)
        enabled, enabled_valid = _observe_enabled(enabled_result)
    try:
        active_result = _run_systemctl("is-active", "--", TIMER_UNIT)
    except (OSError, subprocess.SubprocessError) as error:
        output.append(f"is-active error: {error}")
    else:
        _record_result(output, "is-active", active_result)
        active, active_valid = _observe_active(active_result)
    ok = enabled_valid and active_valid
    return _emit(_receipt(timer=TIMER_UNIT, enabled=enabled, active=active, ok=ok,
                          output="\n".join(output),
                          first_missing_signal=None if ok else "update-service-systemctl-failed"))


def run_toggle(enable: bool) -> int:
    output: list[str] = []
    command = "enable" if enable else "disable"
    try:
        result = _run_systemctl(command, "--now", "--", TIMER_UNIT)
    except (OSError, subprocess.SubprocessError) as error:
        output.append(f"{command} --now error: {error}")
        ok = False
    else:
        _record_result(output, f"{command} --now", result)
        ok = result.returncode == 0
    return _emit(_receipt(timer=TIMER_UNIT,
                          enabled=("enabled" if enable else "disabled") if ok else None,
                          active=enable if ok else False, ok=ok, output="\n".join(output),
                          first_missing_signal=None if ok else "update-service-systemctl-failed"))


def main_status(argv: list[str] | None = None) -> int:
    del argv
    if _read_payload() is None:
        return _emit(_receipt(first_missing_signal="update-service-payload-invalid"))
    return run_status()


def main_on(argv: list[str] | None = None) -> int:
    del argv
    if _read_payload() is None:
        return _emit(_receipt(first_missing_signal="update-service-payload-invalid"))
    return run_toggle(True)


def main_off(argv: list[str] | None = None) -> int:
    del argv
    if _read_payload() is None:
        return _emit(_receipt(first_missing_signal="update-service-payload-invalid"))
    return run_toggle(False)
