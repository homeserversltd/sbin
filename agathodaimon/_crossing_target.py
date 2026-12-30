"""Source-only lookup for staff crossing spellings."""
from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path


PART = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")


def read_index(path: Path) -> dict:
    index = path / "index.json"
    if not index.is_file():
        return {}
    return json.loads(index.read_text(encoding="utf-8"))


def children(path: Path) -> list[str]:
    return list(read_index(path).get("children", []))


def walk_target(root: Path, words: Sequence[str]) -> tuple[Path, list[str], bool]:
    """Return the walked directory, unconsumed words, and whether its prefix exists.

    A slash token is already an address; only space-form words use aliases
    and can continue walking through later words.
    """
    if not words:
        return root, [], True
    first, *tail = words
    slash = "/" in first
    if slash:
        prefix = first.split("/")
    else:
        declaration = read_index(root)
        aliases = declaration.get("aliases", {})
        service_aliases = declaration.get("service_aliases", {})
        if first == "service" and tail and tail[0] in service_aliases:
            prefix = service_aliases[tail.pop(0)]
        else:
            prefix = aliases.get(first, [first])

    if not isinstance(prefix, list) or not prefix:
        raise ValueError("invalid alias declaration")
    path = root
    for i, part in enumerate(prefix):
        if not isinstance(part, str) or not PART.fullmatch(part) or part not in children(path):
            return path, [*prefix[i:], *tail], False
        path /= part
    if not slash:
        for i, part in enumerate(tail):
            if part not in children(path):
                return path, tail[i:], True
            path /= part
        tail = []
    return path, tail, True


def resolve_verb_target(root: Path, pair: Sequence[str]) -> str | None:
    """Resolve exactly two words through aliases and declared children."""
    if len(pair) != 2 or not all(PART.fullmatch(part) for part in pair):
        return None
    try:
        path, remainder, complete = walk_target(root, pair)
    except (ValueError, OSError, TypeError, AttributeError):
        return None
    return path.relative_to(root).as_posix() if complete and not remainder else None