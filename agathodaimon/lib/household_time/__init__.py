"""Household-time receipt contract for the clock and its upstream writer."""
from typing import Any


def receipt(primitive: str, *, ok: bool, changed: bool, first_missing_signal: str = "none", **fields: Any) -> dict[str, Any]:
    return {"primitive": primitive, "ok": ok, "changed": changed,
            "firstMissingSignal": first_missing_signal, **fields}


__all__ = ["receipt"]
