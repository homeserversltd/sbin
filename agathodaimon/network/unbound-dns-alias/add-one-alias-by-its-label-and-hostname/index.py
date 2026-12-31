"""DNS alias create: label, hostname."""
import json
from agathodaimon import _envelope
from agathodaimon._nidus.refusal import named_signal
from agathodaimon.network.dns import _mutate
from agathodaimon.lib.unbound_dns.index import DnsError, DnsManager
from agathodaimon._nidus.receipt_fields import nullable_signal


def _failure(exc):
    signal = named_signal(exc, "dns-alias-create")
    return {"ok": False, "mutation_performed": False, "first_missing_signal": nullable_signal(signal)}


def main(argv=None):
    try:
        request = _envelope.read_fields('label', 'hostname')
    except _envelope.EnvelopeError as exc:
        receipt = _failure(exc)
    else:
        try:
            if not all(isinstance(request.payload.get(key), str) for key in ('label', 'hostname')):
                raise DnsError("dns-input-invalid")
            receipt = _mutate.alias(DnsManager(), "create", request.payload.get('label'), request.payload.get('hostname'))
        except (DnsError, OSError) as exc:
            receipt = _failure(exc)
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
