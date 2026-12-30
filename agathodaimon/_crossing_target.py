"""Source-only lookup for staff crossing spellings."""
from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path


PART = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
ALIASES = {
    "cert": ("network", "cert"),
    "vault": ("storage", "vault"),
    "upload": ("storage", "upload"),
    "nas": ("storage", "nas"),
    "backup": ("storage", "backup"),
    "forgejo": ("storage", "backup", "forgejo"),
    "time": ("settings", "datetime"),
}
SERVICE_ALIASES = {
    "staff-daemon": ("python", "staff-daemon"),
    "ssh-exposure": ("settings", "ssh"),
    "desktop-cache": ("settings", "default-apps", "desktop-cache"),
}


def read_index(path: Path) -> dict:
    index = path / "index.json"
    if not index.is_file():
        return {}
    return json.loads(index.read_text(encoding="utf-8"))


def children(path: Path) -> list[str]:
    return list(read_index(path).get("children", []))


def resolve_verb_target(root: Path, pair: Sequence[str]) -> str | None:
    """Resolve exactly two words through aliases and declared children."""
    if len(pair) != 2 or not all(PART.fullmatch(part) for part in pair):
        return None
    noun, verb = pair
    if noun == "service" and verb in SERVICE_ALIASES:
        parts = SERVICE_ALIASES[verb]
    else:
        parts = (*ALIASES.get(noun, (noun,)), verb)
    path = root
    try:
        for part in parts:
            if part not in children(path):
                return None
            path /= part
    except (ValueError, OSError):
        return None
    return path.relative_to(root).as_posix()