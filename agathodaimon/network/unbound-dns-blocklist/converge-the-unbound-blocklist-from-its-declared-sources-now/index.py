"""DNS resolver/blocklist-update stop."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.unbound_dns import resolver_control
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = _envelope.read_fields()
        receipt = resolver_control("blocklist-update")
    except (_envelope.EnvelopeError) as exc:
        receipt = {"ok": False, "mutation_performed": False, "first_missing_signal": nullable_signal(str(exc))}
    else:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
