"""Read appearance settings."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings import _options, _shared
from agathodaimon.settings.appearance import _theme_compile
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=())
        values = _shared.get_values("appearance")
        result = {"ok": True, "values": values,
                  "options": _options.options("appearance", current_values=values),
                  "drop_in_paths": _theme_compile.drop_in_paths(), "mutation_performed": False}
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
