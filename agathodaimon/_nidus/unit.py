"""Shared systemctl command construction and service verbs."""
from __future__ import annotations

import os
import re
import subprocess
from typing import Callable, Literal, Sequence, overload

from agathodaimon._nidus.run import run
from agathodaimon._nidus.receipt_fields import nullable_signal

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


@overload
def systemctl(
    *args: str, runner: CommandRunner | None = None, text: Literal[True] = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]: ...


@overload
def systemctl(
    *args: str, runner: None = None, text: Literal[False],
    timeout: float | None = None,
) -> subprocess.CompletedProcess[bytes]: ...


@overload
def systemctl(
    *args: str, runner: CommandRunner | None = None, text: bool,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]: ...


def systemctl(
    *args: str, runner: CommandRunner | None = None, text: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    """Capture text by default; an injected runner handles its own timeout."""
    command = [os.environ.get("CADUCEUS_SYSTEMCTL_BIN") or "/usr/bin/systemctl", *args]
    if runner is not None:
        return runner(command)
    if not text:
        return subprocess.run(command, capture_output=True, check=False, timeout=timeout)
    return run(command, timeout=timeout)


def restart(unit: str, *, runner: CommandRunner | None = None) -> subprocess.CompletedProcess[str]:
    return systemctl("restart", unit, runner=runner)


def reload(unit: str, *, runner: CommandRunner | None = None) -> subprocess.CompletedProcess[str]:
    return systemctl("reload", unit, runner=runner)


def reload_or_restart(unit: str, *, runner: CommandRunner | None = None) -> subprocess.CompletedProcess[str]:
    return systemctl("reload-or-restart", unit, runner=runner)


def is_active(unit: str, *, runner: CommandRunner | None = None) -> subprocess.CompletedProcess[str]:
    return systemctl("is-active", unit, runner=runner)


def status(unit: str, *, runner: CommandRunner | None = None) -> subprocess.CompletedProcess[str]:
    return systemctl("status", unit, "--no-pager", runner=runner)


ACTIONS = frozenset({"start", "stop", "restart", "enable", "disable", "status"})
UNIT = re.compile(r"[A-Za-z0-9_:][A-Za-z0-9_.:-]*(?:@[A-Za-z0-9_:][A-Za-z0-9_.:-]*)?\.(?:service|target|mount|path)\Z")
PROPERTIES = {"LoadState": "load_state", "ActiveState": "active_state", "SubState": "sub_state", "UnitFileState": "unit_file_state"}


def _run(args, timeout=30):
    try:
        result = systemctl(*args, timeout=timeout)
        return result.returncode, result.stdout
    except (OSError, subprocess.SubprocessError):
        return None, ""


def _show(prefix, unit):
    code, output = _run([*prefix, "show", unit, "--property=LoadState,ActiveState,SubState,UnitFileState"])
    values = {name: None for name in PROPERTIES.values()}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in PROPERTIES:
            values[PROPERTIES[key]] = value
    return code, values


def control(action, unit, scope, deadline_seconds=30, *, planned=False, allowed_scopes=("system",), scope_guard=None):
    """Control a unit and read it back; the caller may restrict owner-scoped acts."""
    receipt = {"ok": False, "action": action, "unit": unit, "scope": scope,
               "command": None, "returncode": None,
               "observed": {name: None for name in PROPERTIES.values()},
               "readback": {name: None for name in PROPERTIES.values()},
               "mutation_performed": False, "first_missing_signal": None}
    if isinstance(deadline_seconds, bool) or not isinstance(deadline_seconds, (int, float)) or not 1 <= deadline_seconds <= 600:
        receipt["first_missing_signal"] = "invalid-deadline"
        return receipt
    if not isinstance(action, str) or action not in ACTIONS:
        receipt["first_missing_signal"] = "invalid-action"
        return receipt
    if not isinstance(unit, str) or len(unit) > 255 or not UNIT.fullmatch(unit):
        receipt["first_missing_signal"] = "invalid-unit"
        return receipt
    if scope not in allowed_scopes:
        receipt["first_missing_signal"] = "invalid-scope"
        return receipt
    if scope_guard is not None:
        signal = scope_guard(action, unit, scope)
        if signal is not None:
            receipt["first_missing_signal"] = nullable_signal(signal)
            return receipt
    prefix = ["--user", "-M", f"{scope}@.host"] if scope != "system" else []
    command = ["systemctl", *prefix, action, unit]
    if action == "restart" and planned:
        receipt.update(ok=True, command=command, first_missing_signal=None)
        return receipt
    code, initial = _show(prefix, unit)
    receipt["observed"] = dict(initial)
    receipt["readback"] = initial
    if initial["load_state"] == "not-found":
        receipt["first_missing_signal"] = "unit-not-found"
        return receipt
    if code != 0 or initial["load_state"] is None:
        receipt["first_missing_signal"] = "unit-load-state-read-failed"
        return receipt
    if initial["load_state"] != "loaded":
        receipt["first_missing_signal"] = "unit-not-loaded"
        return receipt
    if action in ("start", "stop") and initial["active_state"] is None:
        receipt["first_missing_signal"] = "unit-active-state-read-failed"
        return receipt
    if action in ("enable", "disable") and initial["unit_file_state"] is None:
        receipt["first_missing_signal"] = "unit-file-state-read-failed"
        return receipt
    command_code = 0
    if action != "status":
        receipt["command"] = command
        receipt["mutation_performed"] = (
            (action == "start" and initial["active_state"] in ("inactive", "failed"))
            or (action == "stop" and initial["active_state"] in ("active", "reloading", "activating"))
            or action == "restart"
            or (action == "enable" and initial["unit_file_state"] != "enabled")
            or (action == "disable" and initial["unit_file_state"] != "disabled")
        )
        command_code, _ = _run([*prefix, action, unit], timeout=deadline_seconds)
        receipt["returncode"] = command_code
    read_code, readback = _show(prefix, unit)
    receipt["readback"] = readback
    if action == "status":
        receipt["returncode"] = read_code
    if command_code != 0:
        receipt["first_missing_signal"] = "unit-command-failed"
    elif read_code != 0 or any(value is None for value in readback.values()):
        receipt["first_missing_signal"] = "unit-readback-failed"
    elif readback["load_state"] != "loaded":
        receipt["first_missing_signal"] = "unit-readback-not-loaded"
    else:
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
    return receipt
