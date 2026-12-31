"""Unblock Bluetooth radios."""
import json
from importlib import import_module
from agathodaimon import _envelope

_rfkill = import_module("agathodaimon.network.bluetooth-radio._rfkill")


def main(argv=None):
    try:
        request = _envelope.read_fields("device")
        result = _envelope.attach(_rfkill.set_radio(request.payload, True), request)
    except _envelope.EnvelopeError:
        result = {"ok": False, "action": "bluetooth-radio", "completed": False,
                  "first_missing_signal": "bluetooth-input-invalid"}
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
