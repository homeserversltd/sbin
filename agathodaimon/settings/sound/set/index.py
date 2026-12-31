"""Set sound settings."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings import _shared
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=('output_device', 'input_device', 'volume', 'input_volume', 'muted', 'input_muted', 'card_profile'))
        source = request.value.get("payload", {}) if request.envelope else request.value
        if not isinstance(source, dict):
            source = {}
        changes = {field: request.payload[field] for field in source if field in request.payload}
        if not changes:
            result = {"ok": False, "first_missing_signal": "no-fields-supplied", "mutation_performed": False}
        else:
            receipt = _shared.Receipt("sound", list(changes))
            try:
                for field, value in changes.items():
                    _shared.set_value("sound", field, value, receipt)
                result = receipt.finish(True, receipt.changed)
            except Exception as error:
                receipt.restore_backups()
                result = receipt.finish(False, False, str(error))
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
