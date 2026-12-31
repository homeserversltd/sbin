"""List one level of directories beneath the mounted primary NAS."""
from __future__ import annotations

import json

from _envelope import EnvelopeError, attach, read
from agathodaimon.storage.nas._listing import listing


def main(argv=None):
    del argv
    request = None
    try:
        request = read(known_fields=("path",))
        result = listing(request.payload.get("path", ""))
    except (EnvelopeError, ValueError, UnicodeError):
        result = {"ok": False, "path": None, "folders": [], "truncated": False,
                  "first_missing_signal": "agathodaimon-nas-request-invalid"}
    if request is not None:
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
