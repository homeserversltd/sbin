"""Claim a DHCP reservation and DNS device name as one transaction."""
import json

from agathodaimon import _envelope
from agathodaimon.lib.kea_dhcp.index import DhcpError
from agathodaimon.lib.unbound_dns.index import DnsError
from agathodaimon.network.identity._claim import IdentityClaimCoordinator, IdentityError
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    request = None
    try:
        request = _envelope.read_fields("mac", "hostname", "ip", "auto-ip")
        payload = request.payload
        if not isinstance(payload.get("mac"), str) or not isinstance(payload.get("hostname"), str):
            receipt = {"state": "blocked", "first_failing_boundary": "claim-mac-and-hostname-required", "mutation_performed": False}
        elif not isinstance(payload.get("auto-ip", False), bool):
            receipt = {"state": "blocked", "first_failing_boundary": "claim-auto-ip-must-be-boolean", "mutation_performed": False}
        else:
            receipt = IdentityClaimCoordinator().claim(payload["mac"], payload["hostname"], ip=payload.get("ip"), auto_ip=payload.get("auto-ip", False))
        receipt["ok"] = receipt.get("state") in ("applied", "noop")
    except (DhcpError, DnsError, IdentityError, _envelope.EnvelopeError) as exc:
        receipt = {"ok": False, "state": "blocked", "mutation_performed": False, "first_failing_boundary": str(exc)}
    boundary = receipt.get("first_failing_boundary", "")
    if receipt["ok"]:
        receipt["first_missing_signal"] = None
    elif boundary == "claim-mac-and-hostname-required":
        receipt["first_missing_signal"] = nullable_signal(boundary)
    elif boundary == "claim-auto-ip-must-be-boolean":
        receipt["first_missing_signal"] = "claim-auto-ip-invalid"
    elif boundary.startswith("invalid MAC address:"):
        receipt["first_missing_signal"] = "claim-mac-invalid"
    elif boundary in {"invalid JSON", "JSON object required", "foreign envelope schema"} or boundary.startswith("missing envelope kernel keys:"):
        receipt["first_missing_signal"] = "claim-envelope-invalid"
    else:
        receipt["first_missing_signal"] = "claim-failed"
    if request is not None:
        receipt = _envelope.attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
