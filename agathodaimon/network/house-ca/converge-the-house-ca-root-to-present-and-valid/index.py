"""House CA ensure-root stop."""
import json
from agathodaimon import _envelope

from agathodaimon.lib.house_ca import index as ca

def boolean(payload, name):
    value = payload.get(name, False)
    if type(value) is not bool:
        raise ValueError("agathodaimon-house-ca-boolean-invalid")
    return value

def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields('renewal-authority', 'dry-run')
        p = request.payload
        authority = p.get("renewal-authority")
        if authority is not None and not isinstance(authority, str):
            raise ValueError("agathodaimon-house-ca-renewal-authority-invalid")
        with ca.house_ca_lock():
            receipt = ca.ensure_root(dry_run=boolean(p, "dry-run"), renewal_authority=authority)
    except (_envelope.EnvelopeError, OSError, ValueError, TypeError, AttributeError, RuntimeError, ca.subprocess.CalledProcessError, ca.subprocess.TimeoutExpired) as error:
        signal = "agathodaimon-house-ca-busy" if str(error) == "agathodaimon-house-ca-busy" else ("agathodaimon-house-ca-timeout" if isinstance(error, ca.subprocess.TimeoutExpired) else "agathodaimon-house-ca-refused")
        receipt = ca._refusal("error", signal)
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt.get("ok") else 1
