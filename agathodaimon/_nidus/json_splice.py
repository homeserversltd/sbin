"""Byte-preserving household JSON member splicing."""
from __future__ import annotations

import json
from typing import Any


class ToggleError(ValueError):
    """A named refusal that leaves the household document untouched."""


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, child in pairs:
        if key in value:
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-duplicate-key")
        value[key] = child
    return value


def load(raw: str) -> dict[str, Any]:
    try:
        value = json.loads(raw, object_pairs_hook=_reject_duplicates)
    except (json.JSONDecodeError, ToggleError) as exc:
        raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid") from exc
    if not isinstance(value, dict):
        raise ToggleError("agathodaimon-harmonia-module-toggle-config-not-object")
    return value


def _skip_ws(raw: str, index: int) -> int:
    while index < len(raw) and raw[index].isspace():
        index += 1
    return index


def object_members(raw: str, start: int = 0) -> tuple[int, int, dict[str, tuple[int, int]]]:
    """Return an object's bounds and each direct member value span."""
    decoder = json.JSONDecoder()
    start = _skip_ws(raw, start)
    if start >= len(raw) or raw[start] != "{":
        raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
    index = start + 1
    members: dict[str, tuple[int, int]] = {}
    while True:
        index = _skip_ws(raw, index)
        if index >= len(raw):
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
        if raw[index] == "}":
            return start, index, members
        try:
            key, key_end = decoder.raw_decode(raw, index)
        except json.JSONDecodeError as exc:
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid") from exc
        if not isinstance(key, str) or key in members:
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
        index = _skip_ws(raw, key_end)
        if index >= len(raw) or raw[index] != ":":
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
        value_start = _skip_ws(raw, index + 1)
        try:
            _, value_end = decoder.raw_decode(raw, value_start)
        except json.JSONDecodeError as exc:
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid") from exc
        members[key] = (value_start, value_end)
        index = _skip_ws(raw, value_end)
        if index >= len(raw):
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
        if raw[index] == "}":
            return start, index, members
        if raw[index] != ",":
            raise ToggleError("agathodaimon-harmonia-module-toggle-config-invalid")
        index += 1


def insert_member(raw: str, start: int, end: int, key: str, rendered: str) -> str:
    """Insert one direct JSON member without changing existing member bytes."""
    interior = raw[start + 1 : end]
    if not interior.strip():
        insertion = f'\n  {json.dumps(key)}: {rendered}\n'
    elif "\n" in interior:
        insertion = f',\n  {json.dumps(key)}: {rendered}'
    else:
        insertion = f', {json.dumps(key)}: {rendered}'
    return raw[:end] + insertion + raw[end:]
