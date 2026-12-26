"""Trace context, benchmark timing, and schema limits."""
from __future__ import annotations

import contextvars
import copy
import json
import os
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from agathodaimon._caduceus_socket import request_local_caduceus

LOAD_CONTEXT_SCHEMA = "appliance.load.context.v1"
BENCHMARK_SCHEMA = "caduceus.benchmark.v1"
STAFF_NAMESPACE = "agathodaimon.load_trace.v1"
CADUCEUS_NAMESPACE = "caduceus.load_trace.v1"
MAX_CONTEXT_BYTES = 16 * 1024
MAX_STAMPS = 64
MAX_STAMP_BYTES = 2048
MAX_CORRELATION_BYTES = 256
_SCHEMA_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_SCHEMA_LOCK = RLock()

BENCHMARK_CONTEXT: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "agathodaimon_benchmark", default=None
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _compact(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _serialized_size_bounded(value: Any, limit: int) -> int | None:
    """Measure compact UTF-8 JSON without allocating an oversized encoded body."""
    total = 0
    encoder = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False)
    try:
        for chunk in encoder.iterencode(value):
            if len(chunk) > limit - total:
                return None
            size = len(chunk.encode("utf-8"))
            if size > limit - total:
                return None
            total += size
    except (TypeError, ValueError, UnicodeError):
        return None
    return total


def _process_boot_elapsed_ms() -> tuple[int, bool]:
    """Return the real process-start-to-now CLOCK_BOOTTIME measurement."""
    try:
        stat_text = Path("/proc/self/stat").read_text(encoding="ascii")
        closing = stat_text.rfind(")")
        if closing < 0:
            return 0, False
        fields = stat_text[closing + 1 :].split()
        if len(fields) <= 19:
            return 0, False
        start_ticks = int(fields[19])
        ticks_per_second = int(os.sysconf("SC_CLK_TCK"))
        if start_ticks < 0 or ticks_per_second <= 0:
            return 0, False
        process_start_ns = start_ticks * 1_000_000_000 // ticks_per_second
        boot_now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        elapsed_ns = boot_now_ns - process_start_ns
        if elapsed_ns < 0:
            return 0, False
        return elapsed_ns // 1_000_000, True
    except (OSError, ValueError, IndexError, AttributeError, OverflowError):
        return 0, False


def process_boot_elapsed_ms() -> tuple[int, bool]:
    """Face adapter for the shared, real process-boot measurement."""
    return _process_boot_elapsed_ms()


def _benchmark_enabled(request: Any) -> bool:
    if getattr(request, "envelope", False):
        value = getattr(request, "value", None)
        flags = value.get("flags") if isinstance(value, Mapping) else None
        if isinstance(flags, Mapping) and flags.get("benchmark") is True:
            return True
    context = getattr(request, "load_context", None)
    return bool(
        getattr(request, "load_context_present", False)
        and isinstance(context, Mapping)
        and context.get("benchmark") is True
    )


def benchmark_enabled(request: Any) -> bool:
    """Preserve the existing face benchmark-flag presence semantics."""
    return _benchmark_enabled(request)


def benchmark_requested(envelope: Any) -> bool:
    """Read existing flag detail or canonical load-context detail without narrowing."""
    if not isinstance(envelope, Mapping):
        return False
    flags = envelope.get("flags")
    if isinstance(flags, Mapping) and flags.get("benchmark") is True:
        return True
    payload = envelope.get("payload")
    for container in (payload, envelope):
        if not isinstance(container, Mapping):
            continue
        scoped_flags = container.get("flags")
        context = scoped_flags.get("load_context") if isinstance(scoped_flags, Mapping) else None
        if isinstance(context, Mapping) and context.get("benchmark") is True:
            return True
    return False


def _benchmark_call(
    locus: str,
    operation: Callable[[], Any],
    *,
    success: Callable[[Any], bool] | None = None,
) -> Any:
    context = BENCHMARK_CONTEXT.get()
    if context is None:
        return operation()
    try:
        started_ns = time.perf_counter_ns()
    except Exception:
        try:
            operation_result = operation()
        except BaseException:
            context["timings"].append({"locus": locus, "elapsed_ms": 0, "ok": False})
            raise
        context["timings"].append({"locus": locus, "elapsed_ms": 0, "ok": False})
        return operation_result
    ok = False
    try:
        result = operation()
        ok = success(result) if success is not None else True
        return result
    except BaseException:
        ok = False
        raise
    finally:
        try:
            elapsed_ns = time.perf_counter_ns() - started_ns
            if elapsed_ns < 0:
                elapsed_ns = 0
                ok = False
        except Exception:
            elapsed_ns = 0
            ok = False
        context["timings"].append({
            "locus": locus,
            "elapsed_ms": elapsed_ns // 1_000_000,
            "ok": bool(ok),
        })


def benchmark_call(
    locus: str,
    operation: Callable[[], Any],
    *,
    success: Callable[[Any], bool] | None = None,
) -> Any:
    """Face adapter for the single shared timing engine."""
    return _benchmark_call(locus, operation, success=success)


def _benchmark_boot_entry() -> dict[str, Any]:
    elapsed_ms, ok = _process_boot_elapsed_ms()
    return {"locus": "staff.boot", "elapsed_ms": elapsed_ms, "ok": ok}


def benchmark_boot_entry() -> dict[str, Any]:
    """Face adapter for the legacy benchmark boot row."""
    return _benchmark_boot_entry()


def extract_load_context(envelope: Any) -> tuple[bool, Any]:
    """Return the caller's raw optional flags.load_context without narrowing it."""
    if not isinstance(envelope, Mapping):
        return False, None
    payload = envelope.get("payload")
    for container in (payload, envelope):
        if not isinstance(container, Mapping):
            continue
        flags = container.get("flags")
        if isinstance(flags, Mapping) and "load_context" in flags:
            raw = flags["load_context"]
            if raw is None:
                return False, None
            if _serialized_size_bounded(raw, MAX_CONTEXT_BYTES) is None:
                return True, raw
            return True, copy.deepcopy(raw)
    return False, None


def _caduceus_base_url() -> str:
    # The runtime config remains the sole source for the local Caduceus door.
    from agathodaimon._envelope import appliance_runtime_path

    value = json.loads(appliance_runtime_path("config").read_text(encoding="utf-8"))
    bind = value["caduceus"]["bind"]
    if not isinstance(bind, str) or not bind.strip():
        raise ValueError("caduceus-bind-invalid")
    bind = bind.strip()
    if "://" not in bind:
        bind = "http://" + bind
    parsed = urlsplit(bind)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or not parsed.port:
        raise ValueError("caduceus-bind-invalid")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("caduceus-bind-credentials-refused")
    host = parsed.hostname
    if host in {"0.0.0.0", "::", "[::]", "localhost"}:
        host = "127.0.0.1"
    else:
        import ipaddress

        address = ipaddress.ip_address(host)
        if not address.is_loopback:
            raise ValueError("caduceus-bind-not-local")
        host = "127.0.0.1"
    return f"{parsed.scheme}://{host}:{parsed.port}"


def _load_seat_local(schema_id: str) -> dict[str, Any] | None:
    from agathodaimon._nidus.path import appliance_runtime_path

    try:
        with (appliance_runtime_path("seats") / f"{schema_id}.json").open("rb") as source:
            raw = source.read(64 * 1024 + 1)
    except OSError:
        return None
    if len(raw) > 64 * 1024:
        raise ValueError("schema-seat-too-large")
    seat = json.loads(raw.decode("utf-8"))
    if not isinstance(seat, dict) or seat.get("schema") != schema_id:
        raise ValueError("schema-seat-identity-mismatch")
    return seat


def _load_seat(schema_id: str) -> dict[str, Any]:
    with _SCHEMA_LOCK:
        cached = _SCHEMA_CACHE.get(schema_id)
        if cached is not None:
            _SCHEMA_CACHE.move_to_end(schema_id)
            return cached
    seat = _load_seat_local(schema_id)
    if seat is None:
        status, _, raw = request_local_caduceus(
            "/api/v1/appliance/caduceus-schema-registry/read-one-schema-seat-by-its-id",
            body=json.dumps({"id": schema_id}).encode("utf-8"),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            method="POST", timeout=2.0, max_bytes=64 * 1024 + 1,
            url_override=os.environ.get("CADUCEUS_URL"),
        )
        if not 200 <= status < 300:
            raise ValueError("schema-seat-request-refused")
        if len(raw) > 64 * 1024:
            raise ValueError("schema-seat-too-large")
        answer = json.loads(raw.decode("utf-8"))
        seat = answer.get("seat") if isinstance(answer, dict) and answer.get("ok") is True else None
        if not isinstance(seat, dict) or seat.get("schema") != schema_id:
            raise ValueError("schema-seat-identity-mismatch")
    with _SCHEMA_LOCK:
        _SCHEMA_CACHE[schema_id] = seat
        _SCHEMA_CACHE.move_to_end(schema_id)
        while len(_SCHEMA_CACHE) > 2:
            _SCHEMA_CACHE.popitem(last=False)
    return seat


def warm_schema_seats() -> bool:
    """Load both static seats in the daemon before its children fork."""
    try:
        _load_seat(LOAD_CONTEXT_SCHEMA)
        _load_seat(BENCHMARK_SCHEMA)
        return True
    except Exception:
        return False


def _load_limits() -> tuple[dict[str, int], str | None]:
    try:
        context_seat = _load_seat(LOAD_CONTEXT_SCHEMA)
        benchmark_seat = _load_seat(BENCHMARK_SCHEMA)
        budgets = context_seat.get("budgets")
        if not isinstance(budgets, Mapping):
            raise ValueError("context-seat-budgets-missing")
        seat_limits = {
            "context_bytes": budgets.get("encoded_context_bytes"),
            "stamps": budgets.get("stamps"),
            "stamp_bytes": budgets.get("serialized_stamp_bytes"),
            "benchmark_rows": budgets.get("benchmark_rows_per_stamp"),
        }
        if any(not isinstance(value, int) or isinstance(value, bool) or value <= 0 for value in seat_limits.values()):
            raise ValueError("context-seat-budget-invalid")
        if benchmark_seat.get("schema") != BENCHMARK_SCHEMA:
            raise ValueError("benchmark-seat-identity-mismatch")
        return {
            "context_bytes": min(seat_limits["context_bytes"], MAX_CONTEXT_BYTES),
            "stamps": min(seat_limits["stamps"], MAX_STAMPS),
            "stamp_bytes": min(seat_limits["stamp_bytes"], MAX_STAMP_BYTES),
            "benchmark_rows": min(seat_limits["benchmark_rows"], 1),
        }, None
    except Exception:
        return {}, "load-trace-canonical-seat-unavailable"


def _valid_context(value: Any) -> bool:
    if not isinstance(value, Mapping) or value.get("schema") != LOAD_CONTEXT_SCHEMA:
        return False
    correlation_id = value.get("correlation_id")
    if not isinstance(correlation_id, str) or not correlation_id:
        return False
    try:
        if len(correlation_id.encode("utf-8")) > MAX_CORRELATION_BYTES:
            return False
    except UnicodeError:
        return False
    return isinstance(value.get("stamps"), list)


def _context_fits(value: Any, limits: Mapping[str, int]) -> bool:
    if not _valid_context(value):
        return False
    try:
        if _serialized_size_bounded(value, limits["context_bytes"]) is None:
            return False
        stamps = value["stamps"]
        if len(stamps) > limits["stamps"]:
            return False
        for stamp in stamps:
            if _serialized_size_bounded(stamp, limits["stamp_bytes"]) is None:
                return False
            benchmark = stamp.get("benchmark") if isinstance(stamp, Mapping) else None
            timings = benchmark.get("timings") if isinstance(benchmark, Mapping) else None
            if isinstance(timings, list) and len(timings) > limits["benchmark_rows"]:
                return False
    except Exception:
        return False
    return True


def _diagnostic_only_context(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and "schema" not in value
        and bool(value)
        and set(value).issubset({"trace_unavailable", "trace_incomplete"})
    )


def _merge_contexts(target: Any, returned: Any) -> Any:
    """Merge only same-correlation additive fields and append-only stamp suffixes."""
    if not isinstance(target, dict) or not isinstance(returned, Mapping):
        return copy.deepcopy(target)
    result = copy.deepcopy(target)
    if not _valid_context(target) or not _valid_context(returned):
        return result
    if target.get("correlation_id") != returned.get("correlation_id"):
        result.setdefault("trace_incomplete", "load-trace-correlation-mismatch")
        return result
    target_stamps = result.get("stamps")
    returned_stamps = returned.get("stamps")
    if isinstance(target_stamps, list) and isinstance(returned_stamps, list):
        if returned_stamps[: len(target_stamps)] == target_stamps:
            result["stamps"] = copy.deepcopy(returned_stamps)
        elif target_stamps[: len(returned_stamps)] != returned_stamps:
            result.setdefault("trace_incomplete", "load-trace-returned-stamp-prefix-mismatch")
    for key, value in returned.items():
        if key == "stamps":
            continue
        if key == "next_hop_ancestry" and isinstance(value, list):
            prior = result.get(key)
            if isinstance(prior, list):
                for link in value:
                    if link not in prior:
                        prior.append(copy.deepcopy(link))
            elif key not in result:
                result[key] = copy.deepcopy(value)
        elif key not in result:
            result[key] = copy.deepcopy(value)
    return result
