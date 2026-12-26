"""Transient staff load tracing carried only by the active reply."""
from __future__ import annotations

import base64
import contextvars
import copy
import json
import os
import platform
import sys
import time
import uuid
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import urlsplit

from agathodaimon._caduceus_socket import request_local_caduceus

# Re-export the historical runtime namespace, including private helpers.
from ._load_trace_context import (
    _benchmark_boot_entry,
    benchmark_boot_entry,
    _benchmark_call,
    benchmark_call,
    BENCHMARK_CONTEXT,
    _benchmark_enabled,
    benchmark_enabled,
    benchmark_requested,
    BENCHMARK_SCHEMA,
    _caduceus_base_url,
    CADUCEUS_NAMESPACE,
    _compact,
    _context_fits,
    _diagnostic_only_context,
    extract_load_context,
    LOAD_CONTEXT_SCHEMA,
    _load_limits,
    _load_seat,
    _load_seat_local,
    MAX_CONTEXT_BYTES,
    MAX_CORRELATION_BYTES,
    MAX_STAMP_BYTES,
    MAX_STAMPS,
    _merge_contexts,
    _process_boot_elapsed_ms,
    process_boot_elapsed_ms,
    _SCHEMA_CACHE,
    _SCHEMA_LOCK,
    _serialized_size_bounded,
    STAFF_NAMESPACE,
    _utc_now,
    _valid_context,
    warm_schema_seats,
)
from ._load_trace_invocation import (
    _ACTIVE,
    _ACTIVE_SPAN,
    context_active,
    invocation,
    InvocationHandle,
    _new_handle,
    response_context,
    _Span,
    span,
    _TraceState,
)
from ._load_trace_reply import (
    attach_context,
    _attach_context_value,
    _BoundedTextCapture,
    CLI_REPLY_MAX_BYTES,
    enrich_reply,
    _inject_context,
    loopback_headers,
    merge_reply_context,
    _protected_context,
    _protected_response,
    _reply_failed,
    _returned_context,
    run_cli,
)


# Preserve the facade's original module annotation metadata.
_SCHEMA_CACHE: OrderedDict[str, dict[str, Any]]
BENCHMARK_CONTEXT: contextvars.ContextVar[dict[str, Any] | None]
_ACTIVE: contextvars.ContextVar[InvocationHandle | None]
_ACTIVE_SPAN: contextvars.ContextVar[str | None]
