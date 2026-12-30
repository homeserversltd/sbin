"""Read the IPv4 default gateway from the kernel route table."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
import socket
import struct


def collect():
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            next(routes, None)
            for line in routes:
                fields = line.split()
                if (len(fields) >= 4 and fields[1] == "00000000" and fields[2] != "00000000"
                        and int(fields[3], 16) & 3 == 3):
                    return {"gateway": socket.inet_ntoa(struct.pack("<I", int(fields[2], 16)))}
    except (OSError, ValueError, OverflowError, struct.error):
        pass
    return {"gateway": ""}


def main(argv=None):
    try:
        request = read(known_fields=())
        result = attach({"ok": True, **collect(), "firstMissingSignal": "none", "mutationPerformed": False}, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
