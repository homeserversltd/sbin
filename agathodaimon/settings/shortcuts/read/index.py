"""Read shortcut settings."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings.shortcuts import _acts as shortcuts
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=())
        result = {'ok': True, 'values': shortcuts.values(), 'mutation_performed': False}
        result = attach(result, request)
    except (EnvelopeError, ValueError, OSError, TypeError) as error:
        result = {'ok': False, 'first_missing_signal': nullable_signal(str(error)), 'mutation_performed': False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get('ok') else 1
