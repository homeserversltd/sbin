"""Read whether the face follows its household timezone."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings.datetime import _zone_mode
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read()
        try:
            value = {"ok": True, "changed": False, "mode": _zone_mode.read_mode(), "first_missing_signal": None}
        except (OSError, UnicodeError, ValueError) as error:
            value = {"ok": False, "changed": False, "first_missing_signal": nullable_signal(str(error))}
        value = attach(value, request)
    except EnvelopeError as error:
        value = {"ok": False, "changed": False, "first_missing_signal": nullable_signal(str(error))}
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1
