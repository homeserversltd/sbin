"""Shared Keyman request and redaction helpers."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from agathodaimon import _envelope

BACKEND = "keyman-rust-crown"
PREFIX = ["/usr/bin/sudo", "-n", "/vault/keyman/keyman"]
MAX_OUTPUT = 1024 * 1024
REDACTED = "[REDACTED]"
_SECRET_NAMES = {
    "key", "keymaterial", "privatekey", "secretkey", "seed", "seedphrase",
    "token", "credential", "passphrase", "pin",
}


@dataclass(frozen=True)
class Request:
    value: dict[str, Any]
    payload: dict[str, Any]
    is_envelope: bool


def keyman_receipt_ok(stdout: bytes | str, operation: str, service: str) -> bool:
    """Read a successful secret-free native receipt for this operation and service."""
    try:
        value = json.loads(stdout)
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(value, dict):
        return False
    payload = value.get("payload")
    return (value.get("schema") == "keyman.receipt.v1" and value.get("ok") is True
            and value.get("command") == operation and value.get("secret_free") is True
            and isinstance(payload, dict) and payload.get("service") == service
            and (operation != "delete" or payload.get("deleted") is True))


def _secret_name(name: object) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return (
        "password" in normalized
        or normalized.endswith("pin")
        or normalized in _SECRET_NAMES
        or normalized in {"keybytes", "keydata", "keyfilematerial"}
    )


def _collect_secret_values(value: Any, found: set[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if _secret_name(key):
                _collect_string_values(child, found)
            else:
                _collect_secret_values(child, found)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_secret_values(child, found)


def _collect_string_values(value: Any, found: set[str]) -> None:
    if isinstance(value, str) and value:
        found.add(value)
    elif isinstance(value, Mapping):
        for child in value.values():
            _collect_string_values(child, found)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_string_values(child, found)


def _collect_secret_names(value: Any, found: set[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and _secret_name(key):
                found.add(key)
            _collect_secret_names(child, found)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_secret_names(child, found)


def _scrub(value: Any, secrets: set[str]) -> Any:
    names: set[str] = set()
    _collect_secret_names(value, names)
    safe = _envelope.redact(value, names=names, secrets=secrets, min_substring=1)
    return _scrub_keys(safe, secrets)


def _scrub_keys(value: Any, secrets: set[str]) -> Any:
    if isinstance(value, Mapping):
        safe: dict[Any, Any] = {}
        for key, child in value.items():
            safe_key = (_envelope.redact_text(key, secrets=secrets)
                        if isinstance(key, str) else key)
            if safe_key in safe:
                marker = next(
                    (chr(code) for code in range(0xE000, 0xF8FF)
                     if all(chr(code) not in secret for secret in secrets)),
                    "_",
                )
                while safe_key in safe:
                    safe_key = f"{safe_key}{marker}"
            safe[safe_key] = _scrub_keys(child, secrets)
        return safe
    if isinstance(value, list):
        return [_scrub_keys(child, secrets) for child in value]
    return value


def _emit(receipt: dict[str, Any], request: Request | None, secrets: set[str]) -> int:
    if request is not None and request.is_envelope:
        receipt = _envelope.attach(
            receipt, _envelope.Request(request.value, True, request.payload, "",
                                       transition=receipt.get("operation")),
        )
    safe = _scrub(receipt, secrets)
    print(json.dumps(safe, separators=(",", ":"), ensure_ascii=False))
    return 0 if safe.get("ok") is True else 1
