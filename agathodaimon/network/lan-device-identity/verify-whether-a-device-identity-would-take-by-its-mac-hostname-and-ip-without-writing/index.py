"""Observe, compare and plan a device identity."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.kea_dhcp.index import DhcpError
from agathodaimon.lib.unbound_dns.index import DnsError
from agathodaimon.network.identity._plan import plan_identity
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields('mac', 'hostname', 'ip', 'move', 'settle')
        result = plan_identity(request.payload)
        signal = result['plan']['signal']
        if signal is None and request.payload['settle'] and not result['diff']['empty']:
            signal = 'identity-did-not-take'
        receipt = {'ok': signal is None, 'actuator': 'network.identity.device_plan', 'action': 'device_plan', 'result': result, 'mutation_performed': False, 'first_missing_signal': nullable_signal(signal or 'none')}
    except (DhcpError, DnsError, _envelope.EnvelopeError, OSError, ValueError) as exc:
        receipt = {'ok': False, 'mutation_performed': False, 'first_missing_signal': nullable_signal(str(exc))}
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(',', ':')))
    return 0 if receipt['ok'] else 1
