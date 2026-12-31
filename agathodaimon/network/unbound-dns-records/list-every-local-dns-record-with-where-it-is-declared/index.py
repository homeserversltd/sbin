"""DNS read stop."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.unbound_dns.index import DnsError, DnsManager
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = _envelope.read_fields()
    except _envelope.EnvelopeError as exc:
        receipt = {"ok": False, "mutation_performed": False, "first_missing_signal": nullable_signal(str(exc))}
    else:
        try:
            receipt = {"actuator": "network.dns.read", "action": "read", "ok": True, "result": DnsManager().read(), "mutation_performed": False, "first_missing_signal": None}
        except DnsError as exc:
            receipt = {"ok": False, "mutation_performed": False, "first_missing_signal": nullable_signal(str(exc))}
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
