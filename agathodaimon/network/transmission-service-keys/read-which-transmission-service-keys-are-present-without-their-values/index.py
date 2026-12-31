"""Native Transmission service key status stop."""
from __future__ import annotations

from typing import Any

from agathodaimon.transmission import _keys, runtime as rt
from agathodaimon.transmission._keys import (
    _fail, _observe_key_map, _receipt, _service_names, _signal, _step, _vault_mount_proven,
)


_BAND = "network/transmission-service-keys/read-which-transmission-service-keys-are-present-without-their-values"


def _status() -> dict[str, Any]:
    receipt = _receipt("status")
    if not _vault_mount_proven():
        return _fail(receipt, "transmission-vault-locked")
    try:
        _providers, names = _service_names()
        receipt["services"] = names
        step = _step(
            receipt, "key-presence-readback", {"services": names}, False,
            "no-follow-stat-key-files", {"keys": None, "complete": False},
        )
        try:
            keys = _observe_key_map(receipt, names)
        except rt.TransmissionError as failure:
            step["finalState"] = {"keys": receipt["keys"], "complete": False}
            return _fail(receipt, _signal(failure, "transmission-key-presence-unobservable"))
        step["observed"] = {"keys": keys}
        step["finalState"] = {"keys": keys, "complete": True}
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        return receipt
    except rt.TransmissionError as failure:
        return _fail(receipt, _signal(failure, "transmission-provider-metadata-unreadable"))
    except Exception:
        return _fail(receipt, "transmission-keys-status-failed")


def main(argv=None, *, request=_keys._UNREAD, stamp_band=True) -> int:
    del argv
    return _keys._run_key_action(
        "status", _status, request=request, stamp_band=stamp_band,
        band=_BAND if stamp_band else _keys.LEGACY_BAND,
    )


if __name__ == "__main__":
    raise SystemExit(main())
