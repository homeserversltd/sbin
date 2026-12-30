"""Legacy action selector and Exousia hook for the three native key stops."""
from __future__ import annotations

import re
from collections.abc import Mapping
from importlib import import_module
from typing import Any

from agathodaimon.transmission import _keys


_STOPS = {
    "status": "read-which-transmission-service-keys-are-present-without-their-values",
    "replace": "set-the-username-and-password-of-a-transmission-service-other-than-the-daemon",
    "rotate": "rotate-the-transmission-daemon-login-password-to-a-newly-generated-one",
}
_ACTION_FIELDS = ("action", "op", "operation", "verb")


def _action_value(value: Any) -> str | None:
    return value if isinstance(value, str) and value in _STOPS else None



def select_action(request: Any = None, argv: Any = None, *, envelope: Any = None) -> str | None:
    # The front-door PIN gate still supplies argv; neither gate nor dispatch uses it.
    del argv
    raw = envelope
    if raw is None:
        raw = request if isinstance(request, Mapping) else getattr(request, "value", None)
    if not isinstance(raw, Mapping):
        return "status"
    payload = raw.get("payload")
    if isinstance(payload, Mapping) and "args" in payload:
        arguments = payload.get("args")
        if not isinstance(arguments, list):
            return None
        if arguments:
            if len(arguments) != 1:
                return None
            return _action_value(arguments[0])

    containers = []
    if isinstance(payload, Mapping):
        containers.append(payload)
    containers.append(raw)
    metadata = [container.get("metadata") for container in containers]
    containers.extend(item for item in metadata if isinstance(item, Mapping))
    for container in containers:
        for field in _ACTION_FIELDS:
            if field in container:
                return _action_value(container[field])
    # The front door wraps a bare payload with this band as its transition.
    if raw.get("transition") == _keys.LEGACY_BAND:
        return "status"
    if "transition" in raw:
        transition = raw.get("transition")
        if not isinstance(transition, str) or not transition:
            return None
        parts = [part for part in re.split(r"[./:]", transition) if part]
        return _action_value(parts[-1]) if parts else None
    return "status"



def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    return select_action(envelope=envelope, argv=remainder) in {"replace", "rotate"}



def main(argv: Any = None) -> int:
    del argv
    request = None
    action = None
    try:
        request = _keys._read_request()
        action = select_action(request=request)
        if action is not None:
            module = import_module(f"agathodaimon.network.transmission-service-keys.{_STOPS[action]}.index")
    except Exception as failure:
        return _keys._run_key_action(
            action, lambda: _keys._request_failure(action, failure),
            band=_keys.LEGACY_BAND, stamp_band=False, request=request,
        )
    if action is None:
        return _keys._run_key_action(
            None, lambda: _keys._fail(_keys._receipt(None), "transmission-keys-action-invalid"),
            band=_keys.LEGACY_BAND, stamp_band=False, request=request,
        )
    return module.main(request=request, stamp_band=False)


if __name__ == "__main__":
    raise SystemExit(main())
