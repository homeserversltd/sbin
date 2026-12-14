"""House CA trust-install stop."""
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
        request = _envelope.read_fields('bundle', 'platform', 'fingerprint', 'renew-ring', 'dry-run')
        p = request.payload
        with ca.house_ca_lock():
            receipt = ca.trust_install(p.get("bundle"), p.get("platform", "linux"), dry_run=boolean(p, "dry-run"), fingerprint=p.get("fingerprint"), renew_ring=boolean(p, "renew-ring"))
    except (_envelope.EnvelopeError, OSError, ValueError, TypeError, AttributeError, RuntimeError, ca.subprocess.CalledProcessError, ca.subprocess.TimeoutExpired) as error:
        signal = "agathodaimon-house-ca-busy" if str(error) == "agathodaimon-house-ca-busy" else ("agathodaimon-house-ca-timeout" if isinstance(error, ca.subprocess.TimeoutExpired) else "agathodaimon-house-ca-refused")
        receipt = ca._refusal("error", signal)
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt.get("ok") else 1
