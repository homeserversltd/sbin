"""Read the Caduceus seat port from the appliance configuration."""
import json

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.receipt_fields import nullable_signal


def collect():
    path = appliance_runtime_path("config")
    try:
        with path.open(encoding="utf-8") as config:
            port = json.load(config).get("caduceus", {}).get("seat_port")
        if not isinstance(port, bool) and isinstance(port, int) and 1 <= port <= 65535:
            return {"seat_port": port}
    except (OSError, ValueError, AttributeError):
        pass
    return {"seat_port": None}


def main(argv=None):
    try:
        request = read(known_fields=())
        result = attach({"ok": True, **collect(), "first_missing_signal": None, "mutation_performed": False}, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
