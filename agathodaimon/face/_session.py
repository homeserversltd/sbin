"""Owner identity, session discovery, process launch, and FaceDoor receipts."""
from __future__ import annotations

import os
import pwd
import shutil
import subprocess
from dataclasses import replace
from typing import Any, Callable, Mapping, Sequence

from agathodaimon import _load_trace
from agathodaimon._envelope import EnvelopeError, Request, attach, read
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.receipt import emit
from agathodaimon.lib.owner_session import (
    DEFAULT_OWNER_HOME, FaceError, OWNER_USER, owner_home, owner_run,
    owner_session_command, owner_session_environment, owner_spawn,
    _absolute_home, _carry_presentation_environment, _is_live_owned_socket, _owner,
    _owner_run, _owner_session_environment, _owner_systemctl, _proc_sway_environments,
    _proc_sway_environments_observed, _runtime_dir, _runtime_socket_candidates,
    _runuser_command, _socket_path, _systemctl_environment, _systemctl_environment_observed,
    _volume_owner_switch,
)
from agathodaimon._nidus.receipt_fields import nullable_signal


# Compatibility adapters: the sole clocks and ContextVar live in _load_trace.
_BENCHMARK_CONTEXT = _load_trace.BENCHMARK_CONTEXT
_benchmark_enabled = _load_trace.benchmark_enabled
_process_boot_elapsed_ms = _load_trace.process_boot_elapsed_ms
_benchmark_call = _load_trace.benchmark_call
_benchmark_boot_entry = _load_trace.benchmark_boot_entry


def read_payload() -> Request:
    """Read the public envelope and select the fields used by FaceDoor verbs."""
    return read(known_fields=("payload", "direction", "action", "desktop_id", "menu", "default", "id", "kind", "step", "carry", "ring", "mode"))


def invoke(verb: str, operation: Callable[[dict[str, Any]], Mapping[str, Any]]) -> int:
    """Emit one transient receipt through the shared trace/timing scope."""
    request: Request | None = None
    trace: _load_trace.InvocationHandle | None = None
    benchmark_report: dict[str, Any] | None = None
    try:
        request = read_payload()
        with _load_trace.invocation(
            request.load_context,
            trace_present=request.load_context_present,
            benchmark=_benchmark_enabled(request),
            operation="agathodaimon.face.operation",
        ) as trace:
            try:
                if request.envelope:
                    payload = request.payload
                else:
                    primitive_payload = request.value.get("payload")
                    payload = dict(primitive_payload) if isinstance(primitive_payload, Mapping) else {}
                fields = dict(operation(payload))
                fields.setdefault("ok", True)
                fields.setdefault("first_missing_signal", None)
                receipt = {"verb": verb, **fields}
            except EnvelopeError as error:
                receipt = {"verb": verb, "ok": False, "first_missing_signal": nullable_signal(str(error))}
            except FaceError as error:
                receipt = {
                    "verb": verb,
                    "ok": False,
                    "first_missing_signal": nullable_signal(error.signal),
                    **error.fields,
                }
            except Exception:
                receipt = {"verb": verb, "ok": False, "first_missing_signal": f"face-{verb}-operation-failed"}
            if trace is not None:
                trace.set_outcome("failed" if receipt.get("ok") is False else "ok")
                benchmark_report = trace.benchmark_report()
        if request is not None and trace is not None:
            request = replace(request, returned_load_context=trace.response_context())
    except EnvelopeError as error:
        receipt = {"verb": verb, "ok": False, "first_missing_signal": nullable_signal(str(error))}
    if request is not None:
        receipt = attach(receipt, request)
    if benchmark_report is not None:
        receipt["benchmark"] = benchmark_report
    return emit(receipt)


def _root_process_run(
    argv: Sequence[str], environment: Mapping[str, str], *, action: str, timeout: float = 5,
) -> subprocess.CompletedProcess[str]:
    def run() -> subprocess.CompletedProcess[str]:
        try:
            return nidus_run(list(argv), timeout=timeout, env=environment)
        except (OSError, subprocess.SubprocessError) as error:
            return subprocess.CompletedProcess(list(argv), 127, "", type(error).__name__)

    accepted = (0, 1) if action == "pgrep" else (0,)
    return _benchmark_call(
        f"staff.act root {action}", run,
        success=lambda result: isinstance(result, subprocess.CompletedProcess) and result.returncode in accepted,
    )


def _require_string(payload: Mapping[str, Any], key: str, signal: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise FaceError(signal)
    return value


def _owner_utility(name: str) -> str | None:
    return shutil.which(name, path=os.environ.get("PATH", os.defpath))
