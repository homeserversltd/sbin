"""Read the appliance's Ruyi perspective, filling it once on live demand."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.run import run

_MAC = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
_MAX_BYTES = 8 * 1024 * 1024
_ANNOUNCE = ("/usr/local/bin/harmonia", "ruyi", "announce")


def _read_object(path: Path) -> dict[str, Any] | None:
    if not path.is_absolute() or not path.name or ".." in path.parts:
        return None
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        parent = os.open("/", dir_flags)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, dir_flags, dir_fd=parent)
                os.close(parent)
                parent = child
            with os.fdopen(os.open(path.name, file_flags, dir_fd=parent), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    return None
                raw = stream.read(_MAX_BYTES + 1)
        finally:
            os.close(parent)
        if len(raw) > _MAX_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _has_mac(row: Any) -> bool:
    mac = row.get("mac") if isinstance(row, dict) else None
    return isinstance(mac, str) and _MAC.fullmatch(mac) is not None


def _read_populated(path: Path, require_gateway: bool) -> dict[str, Any] | None:
    data = _read_object(path)
    if data is not None and _has_mac(data.get("self")):
        if not require_gateway or _has_mac(data.get("gateway_seat")):
            return data
    return None


def read_perspective(*, require_gateway: bool = False, path: Path | None = None) -> dict[str, Any] | None:
    """Return a populated perspective; an explicit path is always read-only."""
    target = appliance_runtime_path("ruyi") if path is None else path
    data = _read_populated(target, require_gateway)
    if data is not None or path is not None or runtime_root() != Path("/") or os.geteuid() != 0:
        return data
    try:
        run(_ANNOUNCE, timeout=10, stdin=subprocess.DEVNULL, discard_stdout=True,
            discard_stderr=True, kill_group=True)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return _read_populated(target, require_gateway)


def read_scratch_gateway(path: Path) -> dict[str, Any] | None:
    """Read a legacy box-sync proof fixture, which need not carry a self row."""
    data = _read_object(path)
    if data is not None and _has_mac(data.get("gateway_seat")):
        return data["gateway_seat"]
    return None
