"""One metadata-only deed for each native Keyman custody invocation."""
from __future__ import annotations

import re
import time


def _safe_target(deed_target: str = "") -> str:
    if isinstance(deed_target, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,47}", deed_target):
        return deed_target
    return ""


def call(operation, runner, *args, **kwargs):
    """Call a backend without recording its arguments, payload, or output."""
    deed_target = kwargs.pop("deed_target", "")
    safe_target = _safe_target(deed_target)
    if operation not in ("newkey", "delete", "export", "crypto-create",
                         "rotate-suite", "update-luks", "update-transmission"):
        raise ValueError("unsupported Keyman custody operation")
    started = time.monotonic()
    ok = False
    try:
        result = runner(*args, **kwargs)
        rc = result.get("returncode") if isinstance(result, dict) else getattr(result, "returncode", None)
        ok = rc == 0
        return result
    finally:
        from agathodaimon._deed import send
        send("keyman", operation, ok, target=safe_target, duration_ms=int((time.monotonic() - started) * 1000))
