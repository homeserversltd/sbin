"""Schedule the restart of one currently listed name after two seconds."""
import json

from agathodaimon import _envelope
from agathodaimon._nidus.receipt import stamp_receipt
from agathodaimon.appliance._restartable import schedule_restart


_BAND = "appliance/restartable-services/restart-one-listed-face-or-guest-service-by-its-restartable-name"


def main(argv=None):
    try:
        request = _envelope.read_fields("name")
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "appliance-restart-request-invalid"}
    else:
        receipt = _envelope.attach(schedule_restart(request.payload.get("name")), request)
    receipt = stamp_receipt(receipt, _BAND)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
