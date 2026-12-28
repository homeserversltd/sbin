"""Revoke one paired Sunshine client."""
from agathodaimon.lib import sunshine


def _unpair(payload, password, result):
    uuid = payload.get("uuid")
    if not isinstance(uuid, str) or not uuid.strip():
        raise sunshine.Refusal("sunshine-uuid-required")
    with sunshine.Client(password) as client:
        client.require_running()
        reply = client.request("/api/clients/unpair", {"uuid": uuid})
        result["uuid"] = client.public(uuid)
        sunshine.accepted(reply, "sunshine-unpair-rejected")
        result["unpaired"] = True


def main(argv=None):
    return sunshine.serve(_unpair, ("uuid",), {"unpaired": False, "uuid": ""})
