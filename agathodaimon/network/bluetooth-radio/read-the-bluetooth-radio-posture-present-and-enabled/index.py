"""Read Bluetooth radio posture."""
import json
from importlib import import_module

_rfkill = import_module("agathodaimon.network.bluetooth-radio._rfkill")


def main(argv=None):
    result = _rfkill.read()
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
