"""Request and receipt handling shared by the package stops."""
from __future__ import annotations

import json
from collections.abc import Mapping

from agathodaimon._envelope import EnvelopeError, attach, read

_FIELDS = ("action", "packages", "install_recommends", "include_log", "log_lines")


def _fields(request):
    # A declared payload is authoritative; accept the other envelope rooms for
    # existing staff callers without treating absent or null as a true flag.
    value = request.value
    payload = value.get("payload") if request.envelope else value
    result = {}
    for container in (value, payload):
        if not isinstance(container, Mapping):
            continue
        for source in (container.get("target"), container.get("flags"), container):
            if isinstance(source, Mapping):
                result.update({key: source[key] for key in _FIELDS if key in source})
    return result


def main(mode):
    try:
        request = read(known_fields=_FIELDS, declared_flags=_FIELDS)
        payload = _fields(request)
        if mode == "simulate":
            from ._apt import simulate
            result = simulate(payload.get("action"), payload.get("packages", []),
                              payload.get("install_recommends", True))
            result["mutationPerformed"] = False
        elif mode == "status":
            from ._tx import read_status
            result = read_status(payload.get("include_log", False), payload.get("log_lines", 80))
            result["mutationPerformed"] = False
        else:
            from ._tx import start
            action = "refresh" if mode == "refresh" else payload.get("action")
            packages = [] if mode == "refresh" else payload.get("packages", [])
            result = start(action, packages, payload.get("install_recommends", True))
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
