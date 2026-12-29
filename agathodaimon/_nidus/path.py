"""Shared appliance runtime path resolver."""
from __future__ import annotations

import os
import re
from pathlib import Path

_PRODUCTION_ROOT = Path("/")
_RUNTIME_PATHS = {
    "config": (Path("/etc/appliance/config.json"), ("etc", "appliance", "config.json")),
    "factory": (Path("/etc/appliance/config.factory"), ("etc", "appliance", "config.factory")),
    "profile": (Path("/etc/appliance/profile.json"), ("etc", "appliance", "profile.json")),
    "ruyi": (Path("/etc/appliance/ruyi.json"), ("etc", "appliance", "ruyi.json")),
    "seats": (Path("/opt/caduceus/source/schema"), ("opt", "caduceus", "source", "schema")),
    "sysfs": (Path("/sys"), ("sys",)),
    "model-engine": (Path("/usr/local/bin/llama-server"), ("usr", "local", "bin", "llama-server")),
    "skeleton": (Path("/root/key/skeleton.key"), ("root", "key", "skeleton.key")),
    "xenia": (Path("/etc/appliance/xenia.json"), ("etc", "appliance", "xenia.json")),
}


def _has_dot_segments(raw: str) -> bool:
    return any(part in (".", "..") for part in raw.split("/"))


def runtime_root() -> Path:
    """Return the one absolute appliance root, or refuse an invalid selection."""
    primary = os.environ.get("CADUCEUS_ROOT")
    legacy = os.environ.get("AGATHODAIMON_SCRATCH_ROOT")
    if primary is not None:
        if not primary.startswith("/") or "\x00" in primary or _has_dot_segments(primary):
            raise ValueError("invalid CADUCEUS_ROOT")
        # Linux treats repeated leading slashes as a single root separator.
        root = _PRODUCTION_ROOT / primary.lstrip("/")
        if legacy is not None and (
            not legacy.startswith("/")
            or _has_dot_segments(legacy)
            or _PRODUCTION_ROOT / legacy.lstrip("/") != root
        ):
            raise ValueError("conflicting CADUCEUS_ROOT and AGATHODAIMON_SCRATCH_ROOT")
        return root
    if legacy is None:
        return _PRODUCTION_ROOT
    root = Path(legacy)
    if not root.is_absolute() or root == _PRODUCTION_ROOT or _has_dot_segments(legacy):
        raise ValueError("invalid AGATHODAIMON_SCRATCH_ROOT")
    return root


def appliance_runtime_path(coordinate: str) -> Path:
    """Return one production path or its isolated absolute fake-root coordinate."""
    if coordinate not in _RUNTIME_PATHS:
        raise ValueError("unknown appliance runtime coordinate")
    production, relative = _RUNTIME_PATHS[coordinate]
    root = runtime_root()
    if root == _PRODUCTION_ROOT:
        return production
    return root.joinpath(*relative)


def rooted_path(path: str) -> Path:
    """Resolve an absolute service path, retaining the legacy scratch containment guard."""
    root = runtime_root()
    target = root / path.lstrip("/")
    scratch = os.environ.get("AGATHODAIMON_SCRATCH_ROOT")
    if scratch is not None:
        requested = Path(scratch)
        if (not requested.is_absolute() or requested != requested.resolve()
                or requested == Path("/") or root != requested
                or not target.parent.resolve().is_relative_to(requested)):
            raise OSError("scratch-path-outside-root")
    return target


def bridge_legacy_scratch_root() -> None:
    """Export the legacy alias at the front door for unconverted readers."""
    primary = os.environ.get("CADUCEUS_ROOT")
    if primary is None or "AGATHODAIMON_SCRATCH_ROOT" in os.environ:
        return
    try:
        root = runtime_root()
    except ValueError:
        # Let the front door report invalid roots through its seat-read refusal.
        return
    if root != _PRODUCTION_ROOT:
        os.environ["AGATHODAIMON_SCRATCH_ROOT"] = primary


def shelf_version(root: Path | None = None) -> str:
    """Read the package shelf version, falling back to its content seat."""
    root = root if root is not None else Path(__file__).resolve().parents[1]
    for candidate in (root.parent / "VERSION", root / "VERSION"):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            continue
    # The content seat is read-only. The override permits isolated observations.
    git_dir = Path(os.environ.get("AGATHODAIMON_CONTENT_SEAT", "/opt/sbin/source")) / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            if not ref.startswith("refs/") or any(part in {"", ".", ".."} for part in ref.split("/")):
                return "unknown"
            try:
                head = (git_dir / ref).read_text(encoding="utf-8").strip()
            except FileNotFoundError:
                head = ""
                try:
                    with (git_dir / "packed-refs").open(encoding="utf-8") as packed:
                        for line in packed:
                            fields = line.split()
                            if len(fields) == 2 and fields[1] == ref:
                                head = fields[0]
                                break
                except (OSError, UnicodeError):
                    pass
        if re.fullmatch(r"[0-9a-fA-F]{40}", head):
            return "sha-" + head.lower()
    except (OSError, UnicodeError, ValueError):
        pass
    return "unknown"
