"""Read the shared Caduceus seats from the body."""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any


_STAFF_SCHEMA = "caduceus.staff.v1"
STAFF_KERNEL = ("schema", "intent_id", "transition", "version", "timestamp")
SHARED_SEAT_IDS = (
    _STAFF_SCHEMA,
    "caduceus.staff.receipt.v1",
    "caduceus.chord.v1",
    "caduceus.chord.receipt.v1",
)


class ForeignSeat(ValueError):
    def __init__(self, seat_id: str, found: Any):
        self.seat_id = seat_id
        self.found = found
        super().__init__(seat_id)


def read_seats(folder: Path, *, diagnostic: bool = False) -> dict[str, dict[str, Any]]:
    """Return each seat and its state; an unreadable seat is absent."""
    seats = {}
    for seat_id in SHARED_SEAT_IDS:
        try:
            seat = json.loads((folder / (seat_id + ".json")).read_text(encoding="utf-8"),
                              parse_constant=_invalid_json_constant)
        except (OSError, UnicodeError, ValueError, RecursionError):
            seat = None
        if not isinstance(seat, dict):
            seats[seat_id] = {"state": "absent", "schema_version": None, "seat": None}
            continue
        if seat.get("schema") != seat_id:
            if not diagnostic:
                raise ForeignSeat(seat_id, seat.get("schema"))
            seat = None
        elif diagnostic:
            required = seat.get("kernel", {}).get("required") if isinstance(seat.get("kernel"), dict) else None
            if seat_id == _STAFF_SCHEMA:
                expected = set(STAFF_KERNEL)
                if not isinstance(required, list) or len(required) != len(expected) or any(
                        not isinstance(key, str) or key not in expected for key in required
                ) or set(required) != expected:
                    seat = None
            else:
                required, fields = seat.get("required"), seat.get("fields")
                if not isinstance(required, list) or not required or not isinstance(fields, dict) or any(
                        not isinstance(key, str) or not isinstance(fields.get(key), dict) for key in required
                ):
                    seat = None
        if seat is None:
            seats[seat_id] = {"state": "absent", "schema_version": None, "seat": None}
            continue
        seats[seat_id] = {"state": "loaded", "schema_version": seat.get("schema_version"), "seat": seat}
    return seats


class _ObjectPairs(list):
    """Keep duplicate members until their values have been decoded."""


@dataclass(frozen=True, slots=True)
class _IntentNumber:
    """A JSON number lexeme checked by the decoder; never round it to float."""

    literal: str


def dump_intent_projection(value: Any, *, separators: tuple[str, str] | None = None,
                           indent: int | None = None) -> str:
    """Render projected help without narrowing Caduceus's arbitrary-precision numbers."""
    if separators is None:
        separators = ("," if indent is not None else ", ", ": ")
    item_sep, key_sep = separators
    padding = " " * (indent or 0)

    def container(left: str, right: str, parts: list[str], depth: int) -> str:
        if indent is None or not parts:
            return left + item_sep.join(parts) + right
        prefix = "\n" + padding * (depth + 1)
        return left + prefix + (item_sep + prefix).join(parts) + "\n" + padding * depth + right

    def encode(item: Any, depth: int) -> str:
        if isinstance(item, _IntentNumber):
            return item.literal
        if isinstance(item, dict):
            return container("{", "}", [json.dumps(key) + key_sep + encode(child, depth + 1)
                                        for key, child in item.items()], depth)
        if isinstance(item, list):
            return container("[", "]", [encode(child, depth + 1) for child in item], depth)
        return json.dumps(item)

    return encode(value, 0)


def _invalid_json_constant(value: str) -> None:
    raise ValueError("not a JSON constant: " + value)


def _intent_value(value: Any, depth: int = 0) -> Any:
    if isinstance(value, list):
        # serde_json's Value reader rejects the 128th nested container.
        if depth >= 127:
            raise ValueError("intent seat nesting limit")
        if isinstance(value, _ObjectPairs):
            return {_intent_value(key): _intent_value(child, depth + 1) for key, child in value}
        return [_intent_value(child, depth + 1) for child in value]
    if isinstance(value, str):
        # json.loads also accepts isolated escaped surrogates; serde_json doesn't.
        value.encode("utf-8")
    return value


def _read_intent_seat(name: str, directory_fd: int, intent: str) -> dict[str, Any] | None:
    try:
        intent.encode("utf-8")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, encoding="utf-8", closefd=False) as file:
                seat = _intent_value(json.load(file, parse_constant=_invalid_json_constant,
                                               parse_int=_IntentNumber, parse_float=_IntentNumber,
                                               object_pairs_hook=_ObjectPairs))
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError):
        return None
    if (isinstance(seat, dict) and seat.get("schema") == _STAFF_SCHEMA
            and seat.get("intent") == intent and _valid_input_rooms(seat)):
        return seat
    return None


def _valid_input_rooms(seat: dict) -> bool:
    for name in ("payload", "target", "flags"):
        if name not in seat:
            continue
        room = seat[name]
        if not isinstance(room, dict):
            return False
        fields = room.get("fields", room.get("properties", {}))
        required = room.get("required", [])
        if (not isinstance(fields, dict) or not isinstance(required, list)
                or any(not isinstance(field, dict) for field in fields.values())
                or any(not isinstance(key, str) or key not in fields for key in required)):
            return False
    return True


class InvalidIntentSeat(ValueError):
    """A target declaration cannot be read as its named intent."""


def read_intent_seat(folder: Path, intent: str, *, strict: bool = False) -> dict[str, Any] | None:
    """Read one intent, without following symlinks in its path."""
    parts = intent.split("/")
    if not parts or any(not part or part in (".", "..") for part in parts):
        return None
    descriptors = []
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(fd)
        for part in ["intents", *parts[:-1]]:
            fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            descriptors.append(fd)
        name = parts[-1] + ".json"
        seat = _read_intent_seat(name, fd, intent)
        if seat is None and strict:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
            raise InvalidIntentSeat(intent)
        return seat
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        if strict:
            raise InvalidIntentSeat(intent) from None
        return None
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def read_intent_seats(folder: Path) -> tuple[dict[str, dict[str, Any]], list[str]] | None:
    """Reuse the catalogue until a directory or regular seat changes."""
    root = folder / "intents"
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            return None
    except OSError:
        return None

    fingerprint = []
    try:
        for directory, _, names, fd in os.fwalk(root, follow_symlinks=False):
            directory_stat = os.fstat(fd)
            fingerprint.append((directory, "", directory_stat.st_mtime_ns, directory_stat.st_ino))
            for name in names:
                if not name.endswith(".json"):
                    continue
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    fingerprint.append((directory, name, info.st_mtime_ns, info.st_ino))
    except OSError:
        # Preserve the census's best-effort read without caching a partial scan.
        return _load_intent_seats(root)
    return _cached_intent_seats(root, tuple(sorted(fingerprint)))


@lru_cache(maxsize=1)
def _cached_intent_seats(root: Path, fingerprint: tuple):
    return _load_intent_seats(root)


def _load_intent_seats(root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    seats = {}
    invalid = []
    try:
        for directory, _, names, directory_fd in os.fwalk(root, follow_symlinks=False):
            for name in names:
                path = Path(directory) / name
                if path.suffix != ".json":
                    continue
                try:
                    if not stat.S_ISREG(os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode):
                        continue
                except OSError:
                    continue
                intent = path.relative_to(root).with_suffix("").as_posix()
                seat = _read_intent_seat(name, directory_fd, intent)
                if seat is None:
                    invalid.append("intents/" + os.fsencode(intent).decode("utf-8", errors="replace"))
                else:
                    seats[intent] = seat
    except OSError:
        # An unreadable directory does not turn a seat census into a refusal.
        pass
    return seats, sorted(invalid)
