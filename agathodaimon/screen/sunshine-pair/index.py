"""Submit one Moonlight pairing PIN to the local Sunshine service."""
import re

from agathodaimon.lib import sunshine


def _pair(payload, password, result):
    pin = payload.get("pin")
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4}", pin):
        raise sunshine.Refusal("sunshine-pin-invalid")
    name = payload.get("name", "HomeTV")
    pairing_id = payload.get("pairing_id")
    if (not isinstance(name, str) or not name.strip()
            or ("pairing_id" in payload and (not isinstance(pairing_id, str) or not pairing_id.strip()))):
        raise sunshine.Refusal(sunshine.REQUEST_FAILED)
    with sunshine.Client(password) as client:
        client.require_running()
        if pairing_id is None:
            pending = client.pending()
            if not pending:
                raise sunshine.Refusal("sunshine-no-pending-pairing")
            if len(pending) > 1:
                raise sunshine.Refusal("sunshine-multiple-pending-pairings")
            pairing_id = pending[0]["id"]
            if not pairing_id.strip():
                raise sunshine.Refusal(sunshine.REQUEST_FAILED)
        reply = client.request("/api/pin", {"pin": pin, "name": name, "pairing_id": pairing_id})
        result.update(name=client.public(name, pin), pairing_id=client.public(pairing_id, pin))
        sunshine.accepted(reply, "sunshine-pair-rejected")
        result["paired"] = True


def main(argv=None):
    return sunshine.serve(_pair, ("name", "pairing_id"), {
        "paired": False, "name": "", "pairing_id": "",
    }, takes_pin=True)
