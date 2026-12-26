"""Active invocation and nested span state."""
from __future__ import annotations

import contextvars
import copy
import platform
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Mapping

from ._load_trace_context import (
    _benchmark_boot_entry,
    BENCHMARK_CONTEXT,
    BENCHMARK_SCHEMA,
    CADUCEUS_NAMESPACE,
    _context_fits,
    _load_limits,
    MAX_CONTEXT_BYTES,
    MAX_STAMP_BYTES,
    MAX_STAMPS,
    _merge_contexts,
    _process_boot_elapsed_ms,
    _serialized_size_bounded,
    STAFF_NAMESPACE,
    _utc_now,
    _valid_context,
)

_ACTIVE: contextvars.ContextVar[InvocationHandle | None] = contextvars.ContextVar(
    "agathodaimon_load_trace", default=None
)
_ACTIVE_SPAN: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agathodaimon_load_trace_span", default=None
)


class _TraceState:
    def __init__(self, raw_context: Any, limits: dict[str, int], unavailable: str | None):
        self.limits = limits
        self.unavailable = unavailable
        self.incomplete: str | None = None
        self.raw: dict[str, Any] | None = None
        self.correlation_id: str | None = None
        self.root_parent: str | None = None
        self.forwardable = False
        if unavailable is not None:
            self.raw = dict(raw_context) if isinstance(raw_context, Mapping) else None
            self.forwardable = self._can_forward(raw_context)
            return
        if not _valid_context(raw_context):
            self.unavailable = "load-trace-context-invalid"
            self.raw = dict(raw_context) if isinstance(raw_context, Mapping) else None
            return
        encoded_size = _serialized_size_bounded(raw_context, limits["context_bytes"])
        self.raw = dict(raw_context) if encoded_size is None else copy.deepcopy(dict(raw_context))
        self.correlation_id = raw_context["correlation_id"]
        stamps = self.raw.get("stamps")
        self.root_parent = self._parent_from_context(self.raw)
        if encoded_size is None:
            self.incomplete = "load-trace-context-byte-limit"
            return
        if len(stamps) > limits["stamps"]:
            self.incomplete = "load-trace-context-stamp-limit"
            return
        for stamp in stamps:
            if not isinstance(stamp, Mapping) or _serialized_size_bounded(stamp, limits["stamp_bytes"]) is None:
                self.incomplete = "load-trace-stamp-byte-limit"
                return
            benchmark = stamp.get("benchmark")
            timings = benchmark.get("timings") if isinstance(benchmark, Mapping) else None
            if isinstance(timings, list) and len(timings) > limits["benchmark_rows"]:
                self.incomplete = "load-trace-benchmark-row-limit"
                return
        self.forwardable = True

    @staticmethod
    def _can_forward(raw_context: Any) -> bool:
        return _context_fits(
            raw_context,
            {
                "context_bytes": MAX_CONTEXT_BYTES,
                "stamps": MAX_STAMPS,
                "stamp_bytes": MAX_STAMP_BYTES,
                "benchmark_rows": 1,
            },
        )

    @staticmethod
    def _parent_from_context(value: Mapping[str, Any]) -> str | None:
        ancestry = value.get("next_hop_ancestry")
        if isinstance(ancestry, list):
            for link in reversed(ancestry):
                if (
                    isinstance(link, Mapping)
                    and link.get("namespace") == CADUCEUS_NAMESPACE
                    and isinstance(link.get("parent_span_id"), str)
                    and link.get("parent_span_id")
                ):
                    return link["parent_span_id"]
        stamps = value.get("stamps")
        if isinstance(stamps, list):
            for stamp in reversed(stamps):
                if isinstance(stamp, Mapping) and isinstance(stamp.get("span_id"), str) and stamp.get("span_id"):
                    return stamp["span_id"]
        parent = value.get("parent_span_id")
        return parent if isinstance(parent, str) and parent else None

    def _mark_incomplete(self, signal: str) -> None:
        if self.incomplete is None:
            self.incomplete = signal

    def add_stamp(self, stamp: dict[str, Any]) -> bool:
        if self.unavailable is not None or self.raw is None or self.incomplete is not None:
            return False
        try:
            if _serialized_size_bounded(stamp, self.limits["stamp_bytes"]) is None:
                self._mark_incomplete("load-trace-stamp-byte-limit")
                return False
            candidate = copy.deepcopy(self.raw)
            stamps = candidate.get("stamps")
            if not isinstance(stamps, list):
                self._mark_incomplete("load-trace-stamps-invalid")
                return False
            if len(stamps) >= self.limits["stamps"]:
                self._mark_incomplete("load-trace-context-stamp-limit")
                return False
            stamps.append(stamp)
            if _serialized_size_bounded(candidate, self.limits["context_bytes"]) is None:
                self._mark_incomplete("load-trace-context-byte-limit")
                return False
        except Exception:
            self._mark_incomplete("load-trace-context-serialization-failed")
            return False
        self.raw = candidate
        return True

    def merge_returned(self, returned: Any) -> bool:
        if self.unavailable is not None or self.raw is None or not _valid_context(returned):
            return False
        if returned.get("correlation_id") != self.correlation_id:
            self._mark_incomplete("load-trace-correlation-mismatch")
            return False
        current_stamps = self.raw.get("stamps")
        returned_stamps = returned.get("stamps")
        if not isinstance(current_stamps, list) or not isinstance(returned_stamps, list):
            self._mark_incomplete("load-trace-stamps-invalid")
            return False
        if returned_stamps[: len(current_stamps)] != current_stamps:
            self._mark_incomplete("load-trace-returned-stamp-prefix-mismatch")
            return False
        if len(returned_stamps) > self.limits["stamps"]:
            self._mark_incomplete("load-trace-context-stamp-limit")
            return False
        for stamp in returned_stamps[len(current_stamps) :]:
            if not isinstance(stamp, Mapping) or _serialized_size_bounded(stamp, self.limits["stamp_bytes"]) is None:
                self._mark_incomplete("load-trace-stamp-byte-limit")
                return False
            benchmark = stamp.get("benchmark")
            timings = benchmark.get("timings") if isinstance(benchmark, Mapping) else None
            if isinstance(timings, list) and len(timings) > self.limits["benchmark_rows"]:
                self._mark_incomplete("load-trace-benchmark-row-limit")
                return False
        candidate = _merge_contexts(self.raw, returned)
        try:
            if _serialized_size_bounded(candidate, self.limits["context_bytes"]) is None:
                self._mark_incomplete("load-trace-context-byte-limit")
                return False
        except Exception:
            self._mark_incomplete("load-trace-context-serialization-failed")
            return False
        self.raw = candidate
        return True

    def response(self) -> Any:
        if self.raw is None:
            if self.incomplete is not None:
                return {"trace_incomplete": self.incomplete}
            return {"trace_unavailable": {"signal": self.unavailable or "load-trace-context-unavailable"}}
        result = copy.deepcopy(self.raw)
        if self.unavailable is not None:
            result["trace_unavailable"] = {"signal": self.unavailable}
        if self.incomplete is not None:
            result["trace_incomplete"] = self.incomplete
        limit = self.limits.get("context_bytes", MAX_CONTEXT_BYTES)
        if _serialized_size_bounded(result, limit) is None:
            diagnostics: dict[str, Any] = {"load_context": copy.deepcopy(self.raw)}
            if self.unavailable is not None:
                diagnostics["trace_unavailable"] = {"signal": self.unavailable}
            if self.incomplete is not None:
                diagnostics["trace_incomplete"] = self.incomplete
            return diagnostics
        return result

    def forward(self) -> dict[str, Any] | None:
        if not self.forwardable or not isinstance(self.raw, dict):
            return None
        correlation_id = self.raw.get("correlation_id")
        if not isinstance(correlation_id, str) or not correlation_id:
            return None
        return copy.deepcopy(self.raw)


class _Span:
    def __init__(
        self,
        state: _TraceState,
        operation: str,
        parent_span_id: str | None,
        road: str,
        source_state: str,
        cache_state: str,
    ):
        self.state = state
        self.operation = operation
        self.span_id = str(uuid.uuid4())
        self.invocation_id = self.span_id
        self.parent_span_id = parent_span_id
        self.road = road
        self.source_state = source_state
        self.cache_state = cache_state
        self.started_at_utc = _utc_now()
        try:
            self.started_ns: int | None = time.perf_counter_ns()
        except Exception:
            self.started_ns = None
        self.outcome = "ok"

    def fail(self) -> None:
        self.outcome = "failed"

    def finish(self) -> None:
        returned_at = _utc_now()
        elapsed_ms: int | None = None
        timing_ok = False
        timing_signal: str | None = None
        if self.started_ns is not None:
            try:
                elapsed_ns = time.perf_counter_ns() - self.started_ns
                if elapsed_ns >= 0:
                    elapsed_ms = elapsed_ns // 1_000_000
                    timing_ok = True
                else:
                    timing_signal = "monotonic-clock-negative"
            except Exception:
                timing_signal = "monotonic-clock-unavailable"
        else:
            timing_signal = "monotonic-clock-unavailable"
        stamp = {
            "namespace": STAFF_NAMESPACE,
            "hop": "agathodaimon",
            "span_id": self.span_id,
            "invocation_id": self.invocation_id,
            "parent_span_id": self.parent_span_id,
            "operation": self.operation,
            "received_at_utc": self.started_at_utc,
            "returned_at_utc": returned_at,
            "at_utc": returned_at,
            "build_identity": {
                "component": "agathodaimon",
                "runtime": f"{platform.python_implementation()} {platform.python_version()}",
                "source_revision": "unknown",
            },
            "outcome": self.outcome,
            "road": self.road,
            "source_state": self.source_state,
            "cache_state": self.cache_state,
            "staff_instrumented": True,
        }
        if timing_ok:
            stamp["benchmark"] = {
                "schema": BENCHMARK_SCHEMA,
                "timings": [{
                    "locus": self.operation,
                    "elapsed_ms": elapsed_ms,
                    "ok": bool(self.outcome == "ok"),
                }],
            }
        else:
            stamp["benchmark"] = None
            stamp["timing_observation"] = {
                "locus": self.operation,
                "elapsed_ms": None,
                "availability": "unknown",
                "signal": timing_signal,
            }
        self.state.add_stamp(stamp)


class InvocationHandle:
    """One transient invocation and its sole raw load-context carrier."""

    def __init__(self, raw_context: Any, benchmark: bool, trace_present: bool):
        self.benchmark_context = {"timings": []} if benchmark else None
        self.state: _TraceState | None = None
        self.root: _Span | None = None
        self.outcome = "ok"
        self.raw_context = raw_context
        self.trace_unavailable_signal: str | None = None
        if trace_present:
            try:
                if _valid_context(raw_context):
                    limits, unavailable = _load_limits()
                else:
                    limits, unavailable = {}, "load-trace-context-invalid"
                self.state = _TraceState(raw_context, limits, unavailable)
                if self.state.unavailable is None:
                    self.root = _Span(
                        self.state,
                        "agathodaimon.staff.operation",
                        self.state.root_parent,
                        "staff",
                        "staff-process",
                        "not-applicable",
                    )
                    self._add_boot_stamp()
                elif self.benchmark_context is not None:
                    self.benchmark_context["timings"].append(_benchmark_boot_entry())
            except Exception:
                self.root = None
                self.trace_unavailable_signal = "load-trace-instrumentation-unavailable"
                if self.state is not None:
                    self.state.unavailable = self.trace_unavailable_signal
                if self.benchmark_context is not None and not self.benchmark_context["timings"]:
                    self.benchmark_context["timings"].append(_benchmark_boot_entry())
        elif self.benchmark_context is not None:
            self.benchmark_context["timings"].append(_benchmark_boot_entry())

    def _add_boot_stamp(self) -> None:
        if self.state is None or self.root is None:
            return
        elapsed_ms, measured = _process_boot_elapsed_ms()
        returned_at = _utc_now()
        received_at = returned_at
        if measured:
            try:
                received_at = (
                    datetime.now(timezone.utc) - timedelta(milliseconds=elapsed_ms)
                ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            except (OverflowError, ValueError):
                measured = False
        row: dict[str, Any] = {
            "locus": "staff.boot",
            "elapsed_ms": elapsed_ms if measured else None,
            "ok": bool(measured),
        }
        if not measured:
            row["availability"] = "unknown"
            row["signal"] = "process-boot-time-unavailable"
        boot = {
            "namespace": STAFF_NAMESPACE,
            "hop": "agathodaimon",
            "span_id": str(uuid.uuid4()),
            "invocation_id": None,
            "parent_span_id": self.state.root_parent,
            "operation": "agathodaimon.staff.boot",
            "received_at_utc": received_at,
            "returned_at_utc": returned_at,
            "at_utc": returned_at,
            "build_identity": {
                "component": "agathodaimon",
                "runtime": f"{platform.python_implementation()} {platform.python_version()}",
                "source_revision": "unknown",
            },
            "outcome": "ok" if measured else "unknown",
            "road": "staff",
            "source_state": "process-start",
            "cache_state": "not-applicable",
            "staff_instrumented": True,
        }
        if measured:
            boot["benchmark"] = {"schema": BENCHMARK_SCHEMA, "timings": [row]}
        else:
            boot["benchmark"] = None
            boot["timing_observation"] = {
                "locus": "staff.boot",
                "elapsed_ms": None,
                "availability": "unknown",
                "signal": "process-boot-time-unavailable",
            }
        boot["invocation_id"] = boot["span_id"]
        self.state.add_stamp(boot)
        if self.benchmark_context is not None:
            self.benchmark_context["timings"].append(_benchmark_boot_entry())

    def set_outcome(self, outcome: str) -> None:
        self.outcome = "ok" if outcome == "ok" else "failed"
        if self.root is not None:
            self.root.outcome = self.outcome

    def response_context(self) -> Any:
        if self.state is None:
            if self.trace_unavailable_signal is None:
                return None
            if isinstance(self.raw_context, Mapping):
                result = dict(self.raw_context)
                result["trace_unavailable"] = {"signal": self.trace_unavailable_signal}
                if _serialized_size_bounded(result, MAX_CONTEXT_BYTES) is None:
                    return {
                        "load_context": dict(self.raw_context),
                        "trace_unavailable": {"signal": self.trace_unavailable_signal},
                    }
                return result
            return {"trace_unavailable": {"signal": self.trace_unavailable_signal}}
        try:
            return self.state.response()
        except Exception:
            self.mark_incomplete("load-trace-reply-enrichment-unavailable")
            return {"trace_unavailable": {"signal": "load-trace-reply-enrichment-unavailable"}}

    def mark_incomplete(self, signal: str) -> None:
        if self.state is not None:
            self.state._mark_incomplete(signal)

    def benchmark_report(self) -> dict[str, Any] | None:
        if self.benchmark_context is None:
            return None
        return {
            "schema": BENCHMARK_SCHEMA,
            "timings": [dict(row) for row in self.benchmark_context["timings"]],
        }

    def finish(self) -> None:
        if self.root is not None:
            self.root.outcome = self.outcome
            try:
                self.root.finish()
            except Exception:
                self.mark_incomplete("load-trace-finalization-unavailable")


def _new_handle(raw_context: Any, benchmark: bool, trace_present: bool) -> InvocationHandle:
    return InvocationHandle(raw_context, benchmark, trace_present)


@contextmanager
def invocation(
    raw_context: Any = None,
    *,
    trace_present: bool = False,
    benchmark: bool = False,
    operation: str = "agathodaimon.staff.operation",
) -> Iterator[InvocationHandle | None]:
    """Scope one complete invocation; nested CLI/face scopes borrow it unchanged."""
    current = _ACTIVE.get()
    if current is not None:
        yield current
        return
    if not trace_present and not benchmark:
        yield None
        return
    handle = _new_handle(raw_context, benchmark, trace_present)
    if handle.root is not None:
        handle.root.operation = operation
    active_token = _ACTIVE.set(handle)
    span_token = _ACTIVE_SPAN.set(handle.root.span_id if handle.root is not None else None)
    benchmark_token = BENCHMARK_CONTEXT.set(handle.benchmark_context) if handle.benchmark_context is not None else None
    try:
        yield handle
    except BaseException:
        handle.set_outcome("failed")
        handle.finish()
        raise
    else:
        handle.finish()
    finally:
        try:
            if handle.benchmark_context is not None:
                handle.benchmark_context["timings"].clear()
        finally:
            try:
                if benchmark_token is not None:
                    BENCHMARK_CONTEXT.reset(benchmark_token)
            finally:
                try:
                    _ACTIVE_SPAN.reset(span_token)
                finally:
                    _ACTIVE.reset(active_token)


@contextmanager
def span(
    operation: str,
    *,
    road: str = "staff",
    source_state: str = "staff-work",
    cache_state: str = "not-applicable",
) -> Iterator[_Span | None]:
    """Record one actual bounded stage only inside a valid active load context."""
    handle = _ACTIVE.get()
    if handle is None or handle.state is None or handle.state.unavailable is not None:
        yield None
        return
    parent = _ACTIVE_SPAN.get() or handle.root.span_id if handle.root is not None else None
    try:
        stage = _Span(handle.state, operation, parent, road, source_state, cache_state)
    except Exception:
        handle.mark_incomplete("load-trace-span-unavailable")
        yield None
        return
    token = _ACTIVE_SPAN.set(stage.span_id)
    try:
        yield stage
    except BaseException:
        stage.fail()
        raise
    finally:
        _ACTIVE_SPAN.reset(token)
        try:
            stage.finish()
        except Exception:
            handle.mark_incomplete("load-trace-span-finalization-unavailable")


def response_context() -> Any:
    handle = _ACTIVE.get()
    return handle.response_context() if handle is not None else None


def context_active() -> bool:
    """Report only whether this transaction has an active optional context."""
    handle = _ACTIVE.get()
    return handle is not None and handle.state is not None
