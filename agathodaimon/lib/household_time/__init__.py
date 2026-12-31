"""Household-time receipt contract for the clock and its upstream writer."""
from typing import Any


from agathodaimon._nidus.receipt_fields import nullable_signal
def receipt(primitive: str, *, ok: bool, changed: bool, first_missing_signal: str = "none", **fields: Any) -> dict[str, Any]:
    return {"primitive": primitive, "ok": ok, "changed": changed,
            "first_missing_signal": nullable_signal(first_missing_signal), **fields}


__all__ = ["receipt"]
