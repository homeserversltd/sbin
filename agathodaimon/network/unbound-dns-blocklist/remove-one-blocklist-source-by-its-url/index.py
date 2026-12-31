"""DNS blocklist remove stop."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.unbound_dns import execute_blocklist as execute
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = _envelope.read_fields('url', secret=('url',))
        result = execute('remove', request.payload.get('url'))
        result = _envelope.attach(result, request)
    except _envelope.EnvelopeError as exc:
        result = {'ok': False, 'mutation_performed': False, 'first_missing_signal': nullable_signal(str(exc))}
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['ok'] else 1
