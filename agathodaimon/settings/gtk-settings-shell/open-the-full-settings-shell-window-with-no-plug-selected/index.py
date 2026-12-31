"""Open the full settings shell in the owner's session."""
import importlib
import json

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.receipt_fields import nullable_signal

shared = importlib.import_module("agathodaimon.settings.gtk-settings-shell._shared")


def main(argv=None):
    request = None
    try:
        request = read(known_fields=())
        result = shared.launch([shared.CLI, "gui", "settings"])
    except (EnvelopeError, shared.FaceError) as error:
        result = {"ok": False, "launched": False,
                  "first_missing_signal": nullable_signal(getattr(error, "signal", str(error)))}
    if request is not None:
        result = attach(result, request)
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
