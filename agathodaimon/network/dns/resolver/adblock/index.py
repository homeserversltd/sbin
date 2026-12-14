"""DNS resolver/adblock stop."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.unbound_dns.resolver import resolver_control


def main(argv=None, *, enabled=None):
    try:
        request = _envelope.read_fields('enabled')
        receipt = resolver_control("adblock", {"enabled": request.payload.get("enabled") if enabled is None else enabled})
    except (_envelope.EnvelopeError) as exc:
        receipt = {"ok": False, "mutationPerformed": False, "firstMissingSignal": str(exc)}
    else:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
