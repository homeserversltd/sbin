"""Schedule the restart of one currently listed name after two seconds."""
import json

from agathodaimon import _envelope
from agathodaimon.appliance._restartable import schedule_restart


def main(argv=None, *, band: str | None = None):
    try:
        request = _envelope.read_fields("name")
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "appliance-restart-request-invalid"}
    else:
        receipt = _envelope.attach(schedule_restart(request.payload.get("name")), request)
    if band is not None:
        from agathodaimon._nidus.receipt import stamp_receipt

        receipt = stamp_receipt(receipt, band)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
