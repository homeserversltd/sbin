"""Retire a child's HomeServer portal using the house CA composite."""
import json
from agathodaimon import _envelope

from agathodaimon.lib.house_ca import index as ca


def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields('portal', 'owner-mac', 'dry-run')
        p = request.payload
        dry_run = p.get("dry-run", False)
        if type(dry_run) is not bool:
            raise ValueError("agathodaimon-house-ca-boolean-invalid")
        if dry_run and not ca.state_path().parent.is_dir():
            raise ValueError("agathodaimon-house-ca-state-directory-absent")
        with ca.house_ca_lock():
            receipt = ca.portal_retire(p.get("portal"), p.get("owner-mac"), dry_run=dry_run)
    except (_envelope.EnvelopeError, OSError, ValueError, TypeError, AttributeError, RuntimeError, ca.subprocess.CalledProcessError, ca.subprocess.TimeoutExpired) as error:
        signal = "agathodaimon-house-ca-busy" if str(error) == "agathodaimon-house-ca-busy" else ("agathodaimon-house-ca-timeout" if isinstance(error, ca.subprocess.TimeoutExpired) else "agathodaimon-house-ca-refused")
        receipt = ca._refusal("error", signal)
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt.get("ok") else 1
