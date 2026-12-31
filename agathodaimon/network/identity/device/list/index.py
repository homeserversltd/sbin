"""Read the fused identity roster."""
import json
from agathodaimon import _envelope
from agathodaimon._nidus.refusal import named_signal
from agathodaimon.lib.kea_dhcp.index import DhcpError
from agathodaimon.lib.unbound_dns.index import DnsError
from agathodaimon.network.identity._claim import IdentityError
from agathodaimon.network.identity._roster import _device_projection
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields()
        devices, names = _device_projection()
        receipt = {"ok": True, "actuator": "network.identity.device_list", "action": "device_list", "result": devices, "service_names": names, "mutation_performed": False, "first_missing_signal": None}
    except (DhcpError, DnsError, IdentityError, _envelope.EnvelopeError) as exc:
        signal = named_signal(exc, "identity-device-list")
        receipt = {"ok": False, "mutation_performed": False, "first_missing_signal": nullable_signal(signal)}
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
