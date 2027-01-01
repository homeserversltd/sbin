"""Shared reader and additive receipt custody for staff envelopes."""
from __future__ import annotations
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import json, math, re, sys
from contextvars import ContextVar
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence

from agathodaimon import _load_trace
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._seat import STAFF_KERNEL as _FROZEN_KERNEL, read_intent_seat
from agathodaimon._nidus.receipt_fields import nullable_signal
SCHEMA = "caduceus.staff.v1"
SECRET_FIELD_INVALID = "agathodaimon-envelope-secret-field-invalid"
_PIN_FIELDS = ("pin", "oldPin", "newPin")
_REDACTED_PIN = "[REDACTED]"
_gate_pin = ContextVar("staff_gate_pin_present", default=False)
_gate_values: ContextVar[frozenset[str]] = ContextVar("staff_gate_values", default=frozenset())
_gate_carriers: ContextVar[tuple[tuple[str, ...], ...]] = ContextVar("staff_gate_carriers", default=())
_NO_SEAT_SCOPE = object()
_active_seat: ContextVar[dict | None | object] = ContextVar("staff_active_intent_seat", default=_NO_SEAT_SCOPE)
_sensitive_echo = ContextVar("staff_sensitive_echo", default=False)
_capture_read = ContextVar("staff_capture_read", default=False)
_last_read: ContextVar[_ReadEcho | None] = ContextVar("staff_last_read", default=None)
_INPUT_CHUNK_BYTES = 64 * 1024


@contextmanager
def echo_scope():
    """Keep gate, trace policy and the sanitized read local to one invocation."""
    gate_token = _gate_pin.set(False)
    values_token = _gate_values.set(frozenset())
    carriers_token = _gate_carriers.set(())
    echo_token = _sensitive_echo.set(False)
    capture_token = _capture_read.set(True)
    read_token = _last_read.set(None)
    try:
        yield
    finally:
        _last_read.reset(read_token)
        _capture_read.reset(capture_token)
        _sensitive_echo.reset(echo_token)
        _gate_values.reset(values_token)
        _gate_carriers.reset(carriers_token)
        _gate_pin.reset(gate_token)


def mark_gate_pin_present(present: bool, value: object = None, *, carrier: tuple[str, ...] = ()) -> None:
    if present:
        _gate_pin.set(True)
        _sensitive_echo.set(True)
        if isinstance(value, str) and value and value != _REDACTED_PIN:
            _gate_values.set(_gate_values.get() | {value})
        if carrier and value is not None:
            _gate_carriers.set((*_gate_carriers.get(), carrier))


@contextmanager
def intent_scope(seat: dict | None):
    token = _active_seat.set(seat)
    try:
        yield
    finally:
        _active_seat.reset(token)


def secret_names(seat: Mapping | None = None, extra: Sequence[str] = ()) -> set[str]:
    """Find annotated names in the active intent's declaration."""
    result = set(_PIN_FIELDS).union(extra)
    pending = [seat] if seat is not None else []
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for name, child in node.items():
                if isinstance(child, dict) and (child.get("secret") is True or child.get("writeOnly") is True):
                    result.add(name)
                pending.append(child)
        elif isinstance(node, list):
            pending.extend(node)
    return result


def _request_seat(value: Mapping) -> dict | None:
    seat = _active_seat.get()
    if seat is not _NO_SEAT_SCOPE:
        return seat if isinstance(seat, dict) else None
    transition = value.get("transition")
    return (read_intent_seat(appliance_runtime_path("seats"), transition)
            if isinstance(transition, str) and transition else None)


def sensitive_echo() -> bool:
    return _sensitive_echo.get()


@dataclass(frozen=True)
class _ReadEcho:
    value: dict[str, Any]
    verb: str


def last_read_request() -> _ReadEcho | None:
    """Return only a successful staff read's receipt projection, not its input."""
    return _last_read.get()


class EnvelopeError(ValueError): pass


def _envelope_kernel() -> tuple[str, ...]:
    """Read the local seat without letting an unavailable seat disable the kernel."""
    path = appliance_runtime_path("seats") / (SCHEMA + ".json")
    try:
        info = path.stat()
        return _read_envelope_kernel(path, (info.st_mtime_ns, info.st_ino))
    except OSError:
        return _FROZEN_KERNEL


@lru_cache(maxsize=1)
def _read_envelope_kernel(path: Path, fingerprint: tuple[int, int]) -> tuple[str, ...]:
    try:
        seat = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return _FROZEN_KERNEL
    if isinstance(seat, dict):
        schema = seat.get("schema")
        if isinstance(schema, str) and schema != SCHEMA:
            raise EnvelopeError(f"foreign seat {SCHEMA}: {schema!r}")
        kernel = seat.get("kernel")
        if schema == SCHEMA and isinstance(kernel, dict):
            required = kernel.get("required")
            if (isinstance(required, list) and len(required) == len(_FROZEN_KERNEL)
                    and all(isinstance(k, str) for k in required)
                    and set(required) == set(_FROZEN_KERNEL)):
                return tuple(required)
    return _FROZEN_KERNEL


def invalid_kernel_fields(value: Mapping) -> list[str]:
    return [key for key in _envelope_kernel()
            if not isinstance(value.get(key), str) or not value[key].strip()]


def _native_type(value: Any, name: str) -> bool:
    kind = type(value)
    if name == "integer":
        return kind is int or (kind is float and value.is_integer())
    if name == "number":
        return kind is int or (kind is float and math.isfinite(value))
    return kind is {"string": str, "boolean": bool, "array": list, "object": dict, "null": type(None)}.get(name)


def invalid_intent_field(value: Mapping, seat: Mapping | None) -> tuple[str, str, str] | None:
    """Return the first declared presence/type failure, never an input value."""
    if seat is None:
        return None
    pending = [(room, "", value.get(room), seat.get(room)) for room in ("flags", "target", "payload")]
    while pending:
        room, prefix, supplied, schema = pending.pop()
        if not isinstance(schema, dict):
            continue
        fields = schema.get("fields", schema.get("properties"))
        required = schema.get("required")
        required = required if isinstance(required, list) else []
        supplied = supplied if isinstance(supplied, dict) else {}
        for key in required:
            if isinstance(key, str) and key not in supplied:
                return "caduceus-one-name-required-field-missing", room, prefix + key
        if not isinstance(fields, dict):
            continue
        for key, field in fields.items():
            if key not in supplied or not isinstance(field, dict):
                continue
            item = supplied[key]
            types = field.get("type")
            types = [types] if isinstance(types, str) else types if isinstance(types, list) else []
            if item is None:
                valid = key not in required or "null" in types
            else:
                native = [name for name in types if name in (
                    "string", "boolean", "integer", "number", "array", "object", "null")]
                valid = not native or any(_native_type(item, name) for name in native)
            if not valid:
                return "caduceus-one-name-field-type-invalid", room, prefix + key
            if isinstance(item, dict):
                pending.append((room, prefix + key + ".", item, field))
    return None


@dataclass(frozen=True)
class Request:
    value: dict[str, Any]
    envelope: bool
    payload: dict[str, Any]
    raw_envelope: str
    intent_id: Any = None
    transition: Any = None
    version: Any = None
    timestamp: Any = None
    load_context_present: bool = False
    load_context: Any = None
    returned_load_context: Any = None
    secret_fields: tuple[str, ...] = ()
    known_fields: tuple[str, ...] = ()
    declared_flags: tuple[str, ...] = ()
    gate_pin_present: bool = False
    secret_bytes: dict[str, bytearray] = field(default_factory=dict, repr=False, compare=False)
    _byte_echo: _ReadEcho | None = field(default=None, repr=False, compare=False)
    _null_secret_bytes: tuple[str, ...] = field(default=(), repr=False, compare=False)

    @property
    def verb(self) -> str:
        if isinstance(self.transition, str) and self.transition:
            parts = [p for p in re.split(r"[./:]", self.transition) if p]
            return parts[-1] if parts else "unknown"
        return "unknown"
def _selected(source: Mapping[str, Any], names: Sequence[str]) -> dict[str, Any]:
    return {k: source[k] for k in names if k in source}


def wipe_bytes(buffer: bytearray) -> None:
    """Zero the contents of a caller-owned buffer in place."""
    for offset in range(0, len(buffer), _INPUT_CHUNK_BYTES):
        count = min(_INPUT_CHUNK_BYTES, len(buffer) - offset)
        buffer[offset:offset + count] = b"\0" * count


def _read_bytes(data: bytearray, limit: int | None) -> None:
    stream = getattr(sys.stdin, "buffer", None)
    text_fallback = stream is None
    if text_fallback:
        stream = sys.stdin
    while True:
        size = _INPUT_CHUNK_BYTES if limit is None else min(_INPUT_CHUNK_BYTES, limit + 1 - len(data))
        # Budget four bytes per character. With less room, inspect one
        # indivisible character, but do not encode it beyond lookahead.
        block = stream.read(max(1, size // 4) if text_fallback else size)
        if block is None:
            raise BlockingIOError("stdin not ready")
        if not block:
            return
        if isinstance(block, str):
            if text_fallback and size < 4:
                codepoint = ord(block)
                width = 1 + (codepoint > 0x7F) + (codepoint > 0x7FF) + (codepoint > 0xFFFF)
                if width > size and not 0xD800 <= codepoint <= 0xDFFF:
                    del block, codepoint
                    raise EnvelopeError("agathodaimon-envelope-input-too-large")
            block = block.encode("utf-8")
        if limit is not None and len(data) + len(block) > limit:
            del block
            raise EnvelopeError("agathodaimon-envelope-input-too-large")
        data.extend(block)
        del block


def _read_secret_input(limit: int | None, names: Sequence[str]) -> tuple[Any, int]:
    wanted = frozenset(names)
    seen = 0

    def count_named_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal seen
        # Count before last-wins decoding can discard a key or its parent.
        seen += sum(name in wanted for name, _ in pairs)
        return dict(pairs)

    data = bytearray()
    try:
        _read_bytes(data, limit)
        value = json.loads(data.decode("utf-8"), object_pairs_hook=count_named_fields)
        return value, seen
    except EnvelopeError:
        raise
    except (ValueError, OSError, RecursionError):
        # Decoder exceptions can hold the whole input. Do not chain them.
        pass
    finally:
        wipe_bytes(data)
    raise EnvelopeError("invalid JSON")


def _take_secret_bytes(
    source: dict[str, Any], names: Sequence[str], material: dict[str, bytearray],
) -> bool:
    invalid = False
    for name in names:
        if name not in source:
            continue
        text = source.pop(name)
        try:
            if isinstance(text, str):
                material[name] = bytearray(text, "utf-8")
            elif text is not None:
                invalid = True
        except UnicodeEncodeError:
            invalid = True
        finally:
            del text
    return invalid


def read(
    *,
    known_fields: Sequence[str] = (),
    declared_flags: Sequence[str] = (),
    secret: Sequence[str] = (),
    secret_bytes: Sequence[str] = (),
    max_input_bytes: int | None = None,
    byte_stream: bool = False,
    quiet_on_tty: bool = False,
) -> Request:
    """Read stdin as before unless a caller opts into a different intake.

    A quiet TTY supplies the empty primitive without being read. Byte-stream
    input (implicit with a byte limit or secret_bytes) is decoded as UTF-8.
    The limit is inclusive and checked before parsing, using byte lookahead.

    secret_bytes is a sequence of field names, not a bare string. Only direct
    fields of the payload (or flat request) are taken. A direct null is removed
    and treated as absent; other non-string values are invalid. A named field
    elsewhere or occurring more than once is refused before a request returns.
    The final input bytearray is wiped after parsing, not the decoder's
    transient copies or storage owned by the input stream. The caller owns
    the removed field bytearrays in Request.secret_bytes and must zero them
    with wipe_bytes in a finally.
    """
    capture = _capture_read.get()
    if capture:
        _last_read.set(None)
    if max_input_bytes is not None and (
        type(max_input_bytes) is not int or not 0 <= max_input_bytes < sys.maxsize
    ):
        raise EnvelopeError("agathodaimon-envelope-input-bound-invalid")
    if isinstance(secret_bytes, str):
        _sensitive_echo.set(True)
        raise EnvelopeError("agathodaimon-envelope-secret-fields-invalid")
    byte_fields = tuple(secret_bytes)
    if byte_fields:
        _sensitive_echo.set(True)
        if any(not isinstance(name, str) for name in byte_fields):
            raise EnvelopeError("agathodaimon-envelope-secret-fields-invalid")
    seen_secret_fields = 0
    try:
        if quiet_on_tty and sys.stdin.isatty():
            raw = "{}"
            value = json.loads(raw)
        elif byte_fields:
            value, seen_secret_fields = _read_secret_input(max_input_bytes, byte_fields)
            raw = ""  # Rebuilt from the value only after extracting secrets.
        else:
            if byte_stream or max_input_bytes is not None:
                data = bytearray()
                try:
                    _read_bytes(data, max_input_bytes)
                except UnicodeEncodeError as exc:
                    raise EnvelopeError("invalid JSON") from exc
                raw = data.decode("utf-8")
                del data
            else:
                raw = sys.stdin.read()
            value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise EnvelopeError("invalid JSON") from exc
    if not isinstance(value, dict):
        if byte_fields:
            del value
        raise EnvelopeError("JSON object required")
    if not byte_fields and (secret or _gate_pin.get() or _pin_bearing_exousia(value)):
        _sensitive_echo.set(True)
    envelope = "schema" in value
    source = value.get("payload") if envelope else value
    if seen_secret_fields and (
        not isinstance(source, dict) or seen_secret_fields != len(source.keys() & byte_fields)
    ):
        del source, value
        raise EnvelopeError("agathodaimon-envelope-secret-field-placement-invalid")
    material: dict[str, bytearray] = {}
    try:
        null_bytes = tuple(name for name in byte_fields if isinstance(source, dict)
                           and name in source and source[name] is None)
        invalid_secret = bool(byte_fields) and isinstance(source, dict) and _take_secret_bytes(source, byte_fields, material)
        load_context_present, load_context = _load_trace.extract_load_context(value)
        if envelope:
            if value.get("schema") != SCHEMA: raise EnvelopeError("foreign envelope schema")
            missing = invalid_kernel_fields(value)
            if missing: raise EnvelopeError("missing envelope kernel keys: " + ",".join(missing))
        if invalid_secret:
            raise EnvelopeError(SECRET_FIELD_INVALID)
        if byte_fields:
            raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"))

        if envelope:
            source = source if isinstance(source, Mapping) else {}
            payload = _selected(source, tuple(known_fields) + tuple(declared_flags) + tuple(secret))
            for container in (source, value):
                flags = container.get("flags")
                if isinstance(flags, Mapping):
                    scoped = flags.get("exousia")
                    if isinstance(scoped, Mapping):
                        payload.update(_selected(scoped, declared_flags))
                    payload.update(_selected(flags, declared_flags))
        else:
            payload = _selected(value, tuple(known_fields) + tuple(secret))
        for name in byte_fields:
            payload.pop(name, None)
        request = Request(
            value, envelope, payload, raw,
            value.get("intent_id") if envelope else None, value.get("transition") if envelope else None,
            value.get("version") if envelope else None, value.get("timestamp") if envelope else None,
            load_context_present, load_context, secret_fields=tuple(secret) + byte_fields,
            known_fields=tuple(known_fields), declared_flags=tuple(declared_flags),
            gate_pin_present=_gate_pin.get(), secret_bytes=material, _null_secret_bytes=null_bytes,
        )
        if envelope and (capture or byte_fields):
            echo = _read_echo(request)
            if byte_fields:
                # Explicit attach may happen after the stop has wiped the buffers.
                request = replace(request, _byte_echo=echo)
            if capture:
                _last_read.set(echo)
        return request
    except BaseException:
        for buffer in material.values():
            wipe_bytes(buffer)
        raise


def _outcome(receipt: Mapping[str, Any]) -> str:
    first_missing_signal = nullable_signal(receipt.get("first_missing_signal"))
    return "failed" if receipt.get("ok") is False or receipt.get("verified") is False or first_missing_signal is not None else "ok"


def _pin_carriers(value: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return only the declared PIN carrier locations, without walking unknown data."""
    containers = [value]
    payload = value.get("payload")
    if isinstance(payload, Mapping):
        containers.append(payload)
    carriers = list(containers)
    for container in containers:
        flags = container.get("flags")
        if isinstance(flags, Mapping):
            carriers.append(flags)
            exousia = flags.get("exousia")
            if isinstance(exousia, Mapping):
                carriers.append(exousia)
    return carriers


def _pin_bearing_exousia(value: Mapping[str, Any]) -> bool:
    # Do not infer the action from transition: lawful callers can use an
    # unqualified "verify" or "change" transition while carrying a PIN.
    return any(
        any(carrier.get(name) is not None for name in _PIN_FIELDS)
        for carrier in _pin_carriers(value)
    )


def _secret_values(value: Any, names: set[str]) -> set[str]:
    """Collect exact comparisons before replacing any named carrier."""
    values: set[str] = set()
    pending = [(value, False)]
    while pending:
        item, secret = pending.pop()
        if isinstance(item, Mapping):
            pending.extend((child, secret or key in names) for key, child in item.items())
        elif isinstance(item, (list, tuple)):
            pending.extend((child, secret) for child in item)
        elif secret and isinstance(item, str) and item:
            values.add(item)
    return values


def contains_secret(value: Any, names, *, allow_redacted_pin: bool = False) -> bool:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if any(key in names and child is not None and not (
                    allow_redacted_pin and key == "pin" and child == _REDACTED_PIN
            ) for key, child in item.items()):
                return True
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


def _text_scrubber(secrets, min_substring):
    values = {x for x in secrets if isinstance(x, str) and x and x != _REDACTED_PIN}
    pattern = None
    if min_substring is not None:
        parts = sorted((x for x in values if len(x) >= min_substring), key=lambda s: (-len(s), s))
        if parts:
            pattern = re.compile("|".join(map(re.escape, [_REDACTED_PIN, *parts])))

    def scrub(text):
        if text in values:
            return _REDACTED_PIN
        return pattern.sub(_REDACTED_PIN, text) if pattern is not None else text

    return scrub


def redact_text(text: str, secrets=(), *, min_substring=1) -> str:
    return _text_scrubber(secrets, min_substring)(text)


def byte_redactor(secrets):
    marker = _REDACTED_PIN.encode("ascii")
    parts = sorted({item for item in secrets if item}, key=lambda item: (-len(item), item))
    if not parts:
        return lambda value: value
    pattern = re.compile(b"|".join(map(re.escape, parts)))
    return lambda value: pattern.sub(marker, value)


def redact(value: Any, names=(), secrets=(), *, min_substring=4) -> Any:
    denied = set(names)
    return _redact(value, denied, _secret_values(value, denied) | set(secrets), min_substring=min_substring)


def _redact(value: Any, names: set[str], values: set[str], *, min_substring=None) -> Any:
    """Copy the JSON tree without narrowing unknown objects, lists or stamps."""
    scrub = _text_scrubber(values, min_substring)

    def leaf(item):
        if isinstance(item, Mapping):
            return {}
        if isinstance(item, (list, tuple)):
            return []
        return scrub(item) if isinstance(item, str) else item

    result = leaf(value)
    pending = [(value, result)]
    while pending:
        source, target = pending.pop()
        if isinstance(source, Mapping):
            for key, child in source.items():
                if key in names:
                    target[key] = None if child is None else _REDACTED_PIN
                    continue
                target[key] = copied = leaf(child)
                if isinstance(child, (Mapping, list, tuple)):
                    pending.append((child, copied))
        elif isinstance(source, (list, tuple)):
            for child in source:
                copied = leaf(child)
                target.append(copied)
                if isinstance(child, (Mapping, list, tuple)):
                    pending.append((child, copied))
    return result


def _redact_pin_carriers(value: dict[str, Any]) -> dict[str, Any]:
    return _redact_declared(value, _PIN_FIELDS)


def _redact_declared(value: Any, names: Sequence[str]) -> Any:
    return redact(value, names, min_substring=None)


def _record_gate_pin(value: dict[str, Any]) -> None:
    for path in _gate_carriers.get():
        carrier = value
        for key in path:
            carrier = carrier.get(key) if isinstance(carrier, dict) else None
        if isinstance(carrier, dict):
            carrier.setdefault("pin", _REDACTED_PIN)


def _read_echo(request: Request) -> _ReadEcho:
    names = secret_names(_request_seat(request.value), request.secret_fields)
    values = _secret_values(request.value, names)
    if values:
        _sensitive_echo.set(True)
    if request.gate_pin_present:
        values.update(_gate_values.get())
    for buffer in request.secret_bytes.values():
        if buffer:
            try:
                values.add(buffer.decode("utf-8"))
            except UnicodeDecodeError:
                # A caller-built Request may hold binary data with no JSON string alias.
                continue
    value = _redact(request.value, names, values)
    # The byte reader removed these carriers from execution input entirely.
    payload = value.get("payload")
    if isinstance(payload, dict):
        for name in request.secret_bytes:
            payload[name] = _REDACTED_PIN
        for name in request._null_secret_bytes:
            payload[name] = None
    if request.gate_pin_present:
        _record_gate_pin(value)
    verb = _REDACTED_PIN if request.verb in values else request.verb
    return _ReadEcho(value, verb)


def echo_undeclared(value: dict[str, Any]) -> dict[str, Any]:
    """Redact a raw envelope using the intent seat and PIN carriers."""
    gate_pin = _gate_pin.get()
    names = secret_names(_request_seat(value))
    values = _secret_values(value, names) | _gate_values.get()
    if values or gate_pin or _pin_bearing_exousia(value):
        _sensitive_echo.set(True)
    projected = _redact(value, names, values)
    if gate_pin:
        _record_gate_pin(projected)
    return projected


def _attach_envelope(receipt: dict[str, Any], echo: _ReadEcho) -> dict[str, Any]:
    envelope = dict(echo.value)
    stamp = {"verb": echo.verb, "outcome": _outcome(receipt), "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
    # Leave the redacted projection of malformed stamps in place.
    if "stamps" not in envelope or isinstance(envelope["stamps"], list):
        envelope["stamps"] = envelope.get("stamps", []) + [stamp]
    return {**receipt, "envelope": envelope}


def attach(receipt: dict[str, Any], request: Request | _ReadEcho) -> dict[str, Any]:
    if isinstance(request, _ReadEcho):
        # The front door already finished the load-context reply path.
        return _attach_envelope(receipt, request)
    protected = (request.gate_pin_present or _pin_bearing_exousia(request.value)
                 or bool(request.secret_fields or request.secret_bytes or request._byte_echo)
                 or bool(_secret_values(request.value, secret_names(_request_seat(request.value)))))
    if protected:
        _sensitive_echo.set(True)
    explicit_context = (
        request.returned_load_context
        if request.returned_load_context is not None
        else request.load_context if request.load_context_present else None
    )
    if request.envelope:
        echo = request._byte_echo or _read_echo(request)
        receipt = _attach_envelope(receipt, echo)
        if protected and request.returned_load_context is None and request.load_context_present:
            _, explicit_context = _load_trace.extract_load_context(echo.value)
    return _load_trace.attach_context(receipt, explicit_context, protected=protected,
                                      returned_context=request.returned_load_context is not None)


def read_fields(
    *fields: str,
    flags: Sequence[str] = (),
    secret: Sequence[str] = (),
    secret_bytes: Sequence[str] = (),
    max_input_bytes: int | None = None,
    byte_stream: bool = False,
    quiet_on_tty: bool = False,
) -> Request:
    return read(
        known_fields=fields, declared_flags=flags, secret=secret,
        secret_bytes=secret_bytes,
        max_input_bytes=max_input_bytes, byte_stream=byte_stream, quiet_on_tty=quiet_on_tty,
    )
