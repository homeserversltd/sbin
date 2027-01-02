"""Read the selected display through the existing display policy."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings.display import backends, _acts as display
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=())
        selected = backends.select_backend()
        if selected is None:
            result = display._failure("display-backend-unavailable")
        else:
            result = display._get_reply(display._display_settings(selected), selected)
        result = attach(result, request)
    except (EnvelopeError, ValueError, OSError, TypeError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
