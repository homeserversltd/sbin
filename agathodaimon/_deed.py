"""Send bounded staff deeds to the local Caduceus hyalos door."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import re
import sys
import os

from agathodaimon._caduceus_socket import request_local_caduceus
from agathodaimon._envelope import appliance_runtime_path


_debug = False
_attempts: ContextVar[int | None] = ContextVar("staff_deed_attempts", default=None)


@contextmanager
def deed_scope():
    """Count send attempts for one dispatch without suppressing any send."""
    token = _attempts.set(0)
    try:
        yield
    finally:
        _attempts.reset(token)


def sent_count() -> int:
    """Return attempts in this dispatch, including failed posts."""
    return _attempts.get() or 0


@contextmanager
def debug_scope(enabled: bool):
    """Mark deeds only while the staff invocation is active."""
    global _debug
    previous = _debug
    _debug = enabled
    try:
        yield
    finally:
        _debug = previous


def send(organ: str, verb: str, ok: bool, *, target: str = "", duration_ms: int = 0,
         signal: str = "operation-failed", outcome: str | None = None,
         stages: list | None = None, counts: dict | None = None,
         ref: str | None = None) -> bool:
    """Send fixed deed metadata; callers must never supply secret material."""
    count = _attempts.get()
    if count is not None:
        _attempts.set(count + 1)
    try:
        if not all(isinstance(x, str) and x and len(x) <= 48 and
                   all(c.isascii() and (c.isalnum() or c in "-_.") for c in x)
                   for x in (organ, verb)):
            raise ValueError("invalid deed identity")
        if not isinstance(target, str) or len(target) > 48 or any(
            not (c.isascii() and (c.isalnum() or c in "-_.")) for c in target
        ):
            raise ValueError("invalid deed target")
        try:
            profile = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
            body_id = profile.get("body_id") or profile.get("bodyId") or profile.get("profile") or "unknown-body"
            world = profile.get("world") or "appliance"
            if not isinstance(body_id, str):
                body_id = "unknown-body"
            if world not in ("appliance", "monad"):
                world = "appliance"
        except (OSError, ValueError, AttributeError):
            body_id, world = "unknown-body", "appliance"
        if not isinstance(signal, str) or len(signal) > 40 or not all(
            c.isascii() and (c.isalnum() or c in "-_.") for c in signal
        ):
            signal = "operation-failed"
        event = {
            "schema": "hyalos.channel.event.v2",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "body_id": body_id, "world": world, "organ": organ,
            "kind": organ + "." + verb, "level": "info" if ok else "error",
            "ok": bool(ok), "message": "deed recorded",
            "attributes_redacted": {"who": organ, "verb": verb, "target": target,
                                    "outcome": "ok" if ok else "failed",
                                    "signal": "none" if ok else signal,
                                    "first_missing_field": None if ok else verb,
                                    "duration_ms": max(0, int(duration_ms))},
        }
        attributes = event["attributes_redacted"]
        if isinstance(outcome, str) and re.fullmatch(r"[a-z][a-z-]{0,23}", outcome):
            attributes["outcome"] = outcome
        if (isinstance(stages, list) and len(stages) <= 8 and
                all(isinstance(pair, (list, tuple)) and len(pair) == 2 and
                    all(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,24}", token)
                        for token in pair) for pair in stages)):
            attributes["stages"] = stages
        if isinstance(counts, dict):
            valid = {}
            for name, value in counts.items():
                if (isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,23}", name)
                        and type(value) is int and value >= 0):
                    valid[name] = value
                    if len(valid) == 8:
                        break
            if valid:
                attributes["counts"] = valid
        if isinstance(ref, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", ref):
            attributes["ref"] = ref
        for optional in ("ref", "counts", None):
            try:
                data = json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode()
            except ValueError:
                data = b"" if optional is None else b" " * 1024
                if optional is None:
                    raise
            if len(data) < 1024:
                break
            if optional is not None:
                attributes.pop(optional, None)
        if len(data) >= 1024:
            raise ValueError("deed too large")
        mark = b',"debug":true'
        if _debug and len(data) + len(mark) < 1024:
            # Mark the already-bounded JSON object without dropping a field.
            data = data[:-1] + mark + b"}"
        status, _, _ = request_local_caduceus(
            "/api/v1/appliance/hyalos-appliance-log/add-one-schema-stamped-channel-event-to-the-appliance-log-by-appending-it",
            method="POST", body=data, headers={"Content-Type": "application/json"}, timeout=2.0,
            url_override=os.environ.get("CADUCEUS_URL"))
        if not 200 <= status < 300:
            raise OSError("door rejected deed")
        return True
    except Exception:
        try:
            print("caduceus-deed-post-failed", file=sys.stderr)
        except Exception:
            pass
        return False
