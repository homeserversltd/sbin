"""House CA sign-csr stop."""
import copy
from dataclasses import replace
import json
from agathodaimon import _envelope

from agathodaimon.lib.house_ca import index as ca

def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields('csrPem')
        p = request.payload
        with ca.house_ca_lock():
            receipt = ca.sign_csr(p.get("csrPem"))
    except (_envelope.EnvelopeError, OSError, ValueError, TypeError, AttributeError, RuntimeError, ca.subprocess.CalledProcessError, ca.subprocess.TimeoutExpired) as error:
        signal = "agathodaimon-house-ca-busy" if str(error) == "agathodaimon-house-ca-busy" else ("agathodaimon-house-ca-timeout" if isinstance(error, ca.subprocess.TimeoutExpired) else "agathodaimon-house-ca-refused")
        receipt = ca._refusal("error", signal)
    if request is not None:
        carried = copy.deepcopy(request.value)
        container = carried.get("payload") if request.envelope else carried
        if isinstance(container, dict) and "csrPem" in container:
            container["csrPem"] = "[REDACTED]"
        request = replace(request, value=carried, raw_envelope=json.dumps(carried))
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt.get("ok") else 1
