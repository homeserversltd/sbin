"""Set keyboard settings."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings import _parity, _shared
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=('keyboard_layout', 'keyboard_variant', 'caps_lock_behavior', 'repeat_rate', 'repeat_delay'))
        source = request.value.get("payload", {}) if request.envelope else request.value
        if not isinstance(source, dict):
            source = {}
        changes = {field: request.payload[field] for field in source if field in request.payload}
        if not changes:
            result = {"ok": False, "first_missing_signal": "no-fields-supplied", "mutation_performed": False}
        else:
            try:
                result = _parity._set("keyboard", changes)
            except (ValueError, OSError, TypeError) as error:
                result = error.reply() if isinstance(error, _shared.ReceiptFailure) else {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
