"""Request and receipt handling shared by the package stops."""
from __future__ import annotations

import json

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.receipt_fields import nullable_signal

_FIELDS = ("action", "packages", "install_recommends", "include_log", "log_lines")


def main(mode):
    try:
        request = read(known_fields=_FIELDS)
        payload = request.payload
        if mode == "simulate":
            from ._apt import simulate
            result = simulate(payload.get("action"), payload.get("packages", []),
                              payload.get("install_recommends", True))
            result["mutation_performed"] = False
        elif mode == "status":
            from ._tx import read_status
            result = read_status(payload.get("include_log", False), payload.get("log_lines", 80))
            result["mutation_performed"] = False
        else:
            from ._tx import start
            action = "refresh" if mode == "refresh" else payload.get("action")
            packages = [] if mode == "refresh" else payload.get("packages", [])
            result = start(action, packages, payload.get("install_recommends", True))
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
