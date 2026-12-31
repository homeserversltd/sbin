"""Shared provider-key actions and the legacy selector for game routes."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import shlex
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Sequence

from agathodaimon import _envelope
from agathodaimon._nidus.write import atomic_replace

SUPPORTED_KEYS = ("THEGAMESDB_API_KEY", "SCREENSCRAPER_API_KEY")
DEFAULT_PATH = Path("/etc/arch-game-sync/providers.env")
_ACTION_FIELDS = frozenset(("args", "verb"))


class _PayloadRequired(ValueError):
    pass


def provider_path() -> Path:
    return DEFAULT_PATH


def _read() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = provider_path().read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key not in SUPPORTED_KEYS:
            continue
        try:
            parsed = shlex.split(value, comments=False, posix=True)
        except ValueError:
            continue
        if parsed:
            values[key] = parsed[0]
    return values


def status() -> dict[str, Any]:
    values = _read()
    target = provider_path()
    return {
        "ok": True,
        "path": str(target),
        "configured": {key: bool(values.get(key)) for key in SUPPORTED_KEYS},
        "configured_names": [key for key in SUPPORTED_KEYS if values.get(key)],
        "mode": (oct(stat.S_IMODE(target.stat().st_mode)) if target.exists() else None),
        "mutation_performed": False,
    }


def _payload(envelope: Mapping[str, Any]) -> Mapping[str, Any]:
    for key in ("keys", "providers", "metadata"):
        value = envelope.get(key)
        if isinstance(value, Mapping):
            return value
    return envelope


def _read_request() -> _envelope.Request | None:
    try:
        return _envelope.read(quiet_on_tty=True, secret=SUPPORTED_KEYS)
    except _envelope.EnvelopeError as error:
        cause = error.__cause__
        if isinstance(cause, json.JSONDecodeError) and not cause.doc.strip():
            return None
        if str(error) == "JSON object required":
            raise ValueError("crossing input must be a JSON object") from None
        if cause is not None:
            raise cause
        raise


def save(values: Mapping[str, Any]) -> dict[str, Any]:
    unknown = sorted(str(key) for key in values if str(key) not in SUPPORTED_KEYS)
    if unknown:
        raise ValueError("unsupported provider key(s): " + ", ".join(unknown))
    merged = _read()
    for key in SUPPORTED_KEYS:
        if key in values:
            value = values[key]
            if not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
            merged[key] = value
    target = provider_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Runtime-only provider keys. Do not commit real values."]
    lines.extend(f"{key}={shlex.quote(merged[key])}" for key in SUPPORTED_KEYS if merged.get(key))
    content = "\n".join(lines) + "\n"
    old = target.read_text(encoding="utf-8") if target.exists() else None
    atomic_replace(target, content.encode("utf-8"), 0o600, fsync_dir=True)
    return {
        "ok": True,
        "path": str(target),
        "changed": old != content,
        "preserved_existing": True,
        "configured_names": [key for key in SUPPORTED_KEYS if merged.get(key)],
        "mode": "0600",
        "mutation_performed": True,
    }


def _parse_payload_args(words: list[str], *, quiet: bool = False) -> str:
    parser = argparse.ArgumentParser(prog="agathodaimon-games-provider-keys")
    parser.add_argument("operation", choices=("status", "save"), nargs="?", default="status")
    if not quiet:
        return parser.parse_args(words).operation
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return parser.parse_args(words).operation


def _status_transition_matches(envelope: Any, payload: Mapping[str, Any]) -> bool:
    if not isinstance(envelope, Mapping) or "schema" not in envelope:
        return True
    transition = envelope.get("transition")
    if not isinstance(transition, str) or not transition:
        return False
    parts = tuple(part for part in transition.replace(":", "/").replace(".", "/").split("/") if part)
    allowed = {
        ("provider-keys",),
        ("status",),
        ("games", "provider-keys"),
        ("gaming", "provider-keys"),
        ("provider-keys", "status"),
        ("games", "provider-keys", "status"),
        ("gaming", "provider-keys", "status"),
    }
    if parts not in allowed:
        return False
    return all(envelope.get(field) == payload.get(field)
               for field in ("args", "verb") if field in envelope)


def _legacy_selection(
    envelope: Any,
    argv: Sequence[str] | None,
    *,
    quiet: bool,
) -> tuple[str | None, Mapping[str, Any] | None, bool]:
    """Return (operation, payload, pure-status) through one legacy selector."""
    words: Any = None
    request_present = envelope is not None
    if envelope is None:
        payload: Mapping[str, Any] = {}
    elif not isinstance(envelope, Mapping):
        return None, None, False
    elif "schema" in envelope:
        payload_value = envelope.get("payload")
        if not isinstance(payload_value, dict) or not payload_value:
            return None, None, False
        payload = payload_value
        words = payload.get("args")
    else:
        payload = envelope

    remainder = list(argv or ())
    empty_status = not request_present and remainder == ["status"]
    if remainder and remainder != words and not empty_status:
        return None, payload, False

    operation: Any = payload.get("verb")
    explicit_verb = operation
    parsed_words = False
    if isinstance(words, list) and words:
        if all(isinstance(word, str) for word in words):
            try:
                operation = _parse_payload_args(words, quiet=quiet)
            except SystemExit as exc:
                if quiet or exc.code == 2:
                    return None, payload, False
                raise
            parsed_words = True
        elif operation is None:
            operation = words[0]

    if operation == "save":
        return "save", payload, False
    if operation not in (None, "status"):
        # Legacy execution defaults unknown verbs to status. Do not let that
        # fallback itself establish a read-only admission exemption.
        return "status", payload, False

    permitted_fields = set(_ACTION_FIELDS)
    if set(payload) - permitted_fields:
        return "status", payload, False
    pure = operation == "status" or operation is None
    pure = pure and explicit_verb in (None, "status")
    pure = pure and (words is None or isinstance(words, list))
    pure = pure and (not isinstance(words, list) or not words or parsed_words)
    pure = pure and _status_transition_matches(envelope, payload)
    if remainder and not empty_status and remainder != words:
        pure = False
    return "status", payload, pure


def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    operation, _payload_value, pure_status = _legacy_selection(envelope, remainder, quiet=True)
    return not (operation == "status" and pure_status)


def _arguments_invalid() -> int:
    print(json.dumps({"ok": False, "first_missing_signal": "provider-keys-arguments-invalid"}))
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    try:
        request = _read_request()
        if request is not None and request.envelope:
            payload = request.value.get("payload")
            if not isinstance(payload, dict) or not payload:
                raise _PayloadRequired("provider request payload required")
        else:
            payload = request.value if request is not None else {}
        operation, selected_payload, _pure_status = _legacy_selection(
            request.value if request is not None else None, argv, quiet=False
        )
        if operation is None or selected_payload is None:
            return _arguments_invalid()
        result = save(_payload(selected_payload)) if operation == "save" else status()
    except _PayloadRequired as exc:
        print(json.dumps({
            "ok": False,
            "error": str(exc),
            "first_missing_signal": "agathodaimon-provider-keys-payload-required",
            "mutation_performed": False,
        }, sort_keys=True))
        return 2
    except (OSError, TypeError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc), "mutation_performed": False}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def _child_values(request: _envelope.Request) -> Mapping[str, Any]:
    source = request.value.get("payload") if request.envelope else request.value
    if not isinstance(source, dict):
        raise ValueError("provider keys payload must be an object")
    allowed = {"keys", *SUPPORTED_KEYS}
    unknown = sorted(str(key) for key in source if key not in allowed)
    if unknown:
        raise ValueError("unsupported provider key(s): " + ", ".join(unknown))
    if "keys" in source:
        if not isinstance(source["keys"], dict):
            raise ValueError("keys must be an object")
        if any(key in source for key in SUPPORTED_KEYS):
            raise ValueError("provider keys must use either keys or flat fields")
        return source["keys"]
    return {key: source[key] for key in SUPPORTED_KEYS if key in source}


def status_main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args:
            raise ValueError("provider keys are accepted through stdin only")
        request = _envelope.read(known_fields=(), secret=SUPPORTED_KEYS)
        source = request.value.get("payload") if request.envelope else request.value
        if not isinstance(source, dict) or source:
            raise ValueError("provider status accepts no payload fields")
        result = status()
    except (OSError, TypeError, ValueError) as exc:
        result = {"ok": False, "error": str(exc), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1


def set_main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args:
            raise ValueError("provider keys are accepted through stdin only")
        request = _envelope.read(known_fields=("keys",), secret=SUPPORTED_KEYS)
        result = save(_child_values(request))
    except (OSError, TypeError, ValueError) as exc:
        result = {"ok": False, "error": str(exc), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
