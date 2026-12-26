"""Trace propagation, reply attachment, and bounded CLI capture."""
from __future__ import annotations

import base64
import copy
import json
import sys
from typing import Any, Callable, Mapping

from ._load_trace_context import (
    benchmark_requested,
    _compact,
    _diagnostic_only_context,
    extract_load_context,
    LOAD_CONTEXT_SCHEMA,
    MAX_CORRELATION_BYTES,
    _merge_contexts,
)
from ._load_trace_invocation import (
    _ACTIVE,
    invocation,
    InvocationHandle,
    response_context,
)

CLI_REPLY_MAX_BYTES = 1024 * 1024


def _attach_context_value(value: dict[str, Any], context: Any) -> dict[str, Any]:
    result = dict(value)
    if (
        isinstance(context, Mapping)
        and "schema" not in context
        and "load_context" in context
        and set(context).issubset({"load_context", "trace_unavailable", "trace_incomplete"})
    ):
        raw_context = context["load_context"]
        if "load_context" in result:
            result["load_context"] = _merge_contexts(result["load_context"], raw_context)
        else:
            result["load_context"] = copy.deepcopy(raw_context)
        for key in ("trace_unavailable", "trace_incomplete"):
            if key in context:
                result.setdefault(key, copy.deepcopy(context[key]))
        return result
    if _diagnostic_only_context(context):
        for key in ("trace_unavailable", "trace_incomplete"):
            if key in context:
                result.setdefault(key, copy.deepcopy(context[key]))
        return result
    if "load_context" in result:
        result["load_context"] = _merge_contexts(result["load_context"], context)
    else:
        result["load_context"] = copy.deepcopy(context)
    return result


def _protected_context(context: Any) -> Any:
    """Keep only top-level names from the load-context seat; stamps are open."""
    if not isinstance(context, Mapping):
        return None
    if (
        "schema" not in context
        and "load_context" in context
        and set(context).issubset({"load_context", "trace_unavailable", "trace_incomplete"})
    ):
        context = context["load_context"]
        if not isinstance(context, Mapping):
            return None
    from agathodaimon._nidus.path import appliance_runtime_path
    try:
        seat = json.loads((appliance_runtime_path("seats") / (LOAD_CONTEXT_SCHEMA + ".json")).read_text(encoding="utf-8"))
        fields = seat.get("fields") if isinstance(seat, Mapping) and seat.get("schema") == LOAD_CONTEXT_SCHEMA else None
        if not isinstance(fields, Mapping):
            return None
        return {key: copy.deepcopy(value) for key, value in context.items() if key in fields}
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None


def _protected_response(context: Any, handle: InvocationHandle | None, *, returned_context: bool = False) -> Any:
    """Carry the projected context and only a staff-originated diagnostic."""
    projected = None if _diagnostic_only_context(context) else _protected_context(context)
    state = handle.state if handle is not None else None
    signal = state.unavailable if state is not None else (handle.trace_unavailable_signal if handle is not None else None)
    if signal is None and returned_context and _diagnostic_only_context(context):
        diagnostic = context.get("trace_unavailable")
        if isinstance(diagnostic, Mapping):
            signal = diagnostic.get("signal")
    if signal is None:
        return projected
    result: dict[str, Any] = {"trace_unavailable": {"signal": signal}}
    if projected is not None:
        result["load_context"] = projected
    return result


def attach_context(value: Any, explicit_context: Any = None, *, protected: bool = False, returned_context: bool = False) -> Any:
    """Add the active reply carrier without touching raw_envelope or typed fields."""
    if not isinstance(value, dict):
        return value
    try:
        if protected and "load_context" in value:
            value = dict(value)
            value["load_context"] = _protected_context(value["load_context"]) or {}
        context = response_context()
        if context is None:
            context = explicit_context
        if protected:
            context = _protected_response(context, _ACTIVE.get(), returned_context=returned_context)
        if context is None:
            return value
        return _attach_context_value(value, context)
    except Exception:
        handle = _ACTIVE.get()
        if handle is not None:
            handle.mark_incomplete("load-trace-reply-enrichment-unavailable")
        return value


def _returned_context(reply: Any) -> Any:
    if not isinstance(reply, Mapping):
        return None
    for container in (reply, reply.get("payload")):
        if not isinstance(container, Mapping):
            continue
        if "load_context" in container:
            return container["load_context"]
        for envelope_key in ("envelope",):
            envelope = container.get(envelope_key)
            if isinstance(envelope, Mapping):
                flags = envelope.get("flags")
                if isinstance(flags, Mapping) and "load_context" in flags:
                    return flags["load_context"]
        flags = container.get("flags")
        if isinstance(flags, Mapping) and "load_context" in flags:
            return flags["load_context"]
    return None


def merge_reply_context(reply: Any) -> bool:
    """Merge a whole loopback reply's context before its business projection."""
    handle = _ACTIVE.get()
    if handle is None or handle.state is None:
        return False
    try:
        returned = _returned_context(reply)
        if returned is None:
            return False
        return handle.state.merge_returned(returned)
    except Exception:
        handle.mark_incomplete("load-trace-returned-context-unavailable")
        return False


def loopback_headers() -> dict[str, str]:
    """Encode the current raw context for the Caduceus HTTP round trip."""
    handle = _ACTIVE.get()
    if handle is None or handle.state is None:
        return {}
    try:
        context = handle.state.forward()
        if context is None:
            return {}
        correlation_id = context.get("correlation_id")
        if not isinstance(correlation_id, str) or not correlation_id:
            return {}
        correlation_bytes = correlation_id.encode("ascii")
        if len(correlation_bytes) > MAX_CORRELATION_BYTES or any(
            byte < 0x20 or byte > 0x7E for byte in correlation_bytes
        ):
            handle.mark_incomplete("load-trace-correlation-header-unavailable")
            return {}
        encoded = base64.urlsafe_b64encode(_compact(context)).decode("ascii").rstrip("=")
    except Exception:
        handle.mark_incomplete("load-trace-context-serialization-failed")
        return {}
    return {
        "X-Correlation-Id": correlation_id,
        "X-Alkahest-Context": encoded,
    }


class _BoundedTextCapture:
    """Transaction-only JSON output adapter with pass-through after its hard cap."""

    def __init__(self, downstream: Any, limit: int = CLI_REPLY_MAX_BYTES):
        self.downstream = downstream
        self.limit = limit
        self.parts: list[str] = []
        self.size = 0
        self.overflow = False
        self.encoding = getattr(downstream, "encoding", "utf-8")
        self.errors = getattr(downstream, "errors", "strict")

    def write(self, value: str) -> int:
        text = str(value)
        if not text:
            return 0
        if self.overflow:
            return self.downstream.write(text)
        remaining = self.limit - self.size
        if len(text) > remaining:
            size = self.limit + 1
        else:
            size = len(text.encode("utf-8", "surrogatepass"))
        if self.size + size > self.limit:
            self.overflow = True
            buffered = "".join(self.parts)
            self.parts.clear()
            self.size = 0
            if buffered:
                self.downstream.write(buffered)
            return self.downstream.write(text)
        self.parts.append(text)
        self.size += size
        return len(text)

    def flush(self) -> None:
        if self.overflow:
            self.downstream.flush()

    def getvalue(self) -> str:
        return "" if self.overflow else "".join(self.parts)

    def isatty(self) -> bool:
        return bool(self.downstream.isatty())

    def fileno(self) -> int:
        return self.downstream.fileno()

    def writable(self) -> bool:
        return True


def _reply_failed(text: str) -> bool:
    """Observe only public outcome booleans; never retain a reply body in trace state."""
    try:
        value = json.loads(text)
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    return isinstance(value, Mapping) and (value.get("ok") is False or value.get("converged") is False)


def _inject_context(text: str, context: Any, *, protected: bool = False) -> str:
    try:
        value = json.loads(text)
    except (TypeError, ValueError, json.JSONDecodeError):
        return text
    if not isinstance(value, dict):
        return text
    if protected and "load_context" in value:
        value["load_context"] = _protected_context(value["load_context"]) or {}
    value = _attach_context_value(value, context)
    output = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return output + ("\n" if text.endswith(("\n", "\r")) else "")


def run_cli(envelope: Any, operation: str, callback: Callable[[], Any]) -> Any:
    """Scope imports+operation before returning one bounded, enriched CLI JSON reply."""
    present, raw_context = extract_load_context(envelope)
    if not present or _ACTIVE.get() is not None:
        return callback()
    downstream = sys.stdout
    capture = _BoundedTextCapture(downstream)
    sys_module = sys
    handle: InvocationHandle | None = None
    result: Any = None
    try:
        sys_module.stdout = capture
        with invocation(raw_context, trace_present=True, benchmark=benchmark_requested(envelope), operation=operation) as active:
            handle = active
            result = callback()
            if isinstance(result, int) and result != 0 and handle is not None:
                handle.set_outcome("failed")
    finally:
        sys_module.stdout = downstream
        if capture.overflow:
            if handle is not None:
                handle.mark_incomplete("load-trace-cli-reply-byte-limit")
        else:
            payload = capture.getvalue()
            if payload:
                try:
                    context = handle.response_context() if handle is not None else None
                    from agathodaimon._envelope import sensitive_echo
                    protected = sensitive_echo()
                    if protected:
                        context = _protected_response(context, handle)
                    if context is not None:
                        payload = _inject_context(payload, context, protected=protected)
                except Exception:
                    if handle is not None:
                        handle.mark_incomplete("load-trace-reply-enrichment-unavailable")
                downstream.write(payload)
                downstream.flush()
        capture.parts.clear()
        capture.size = 0
    return result


def enrich_reply(value: Any) -> Any:
    """Reply adapter for standalone emitters; never starts or retains a trace."""
    return attach_context(value)
