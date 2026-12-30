"""Read the Caduceus seat port from the appliance configuration."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
import os
from pathlib import Path


def collect():
    try:
        path = Path(os.environ.get("CADUCEUS_ROOT") or "/") / "etc/appliance/config.json"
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
        result = attach({"ok": True, **collect(), "firstMissingSignal": "none", "mutationPerformed": False}, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
