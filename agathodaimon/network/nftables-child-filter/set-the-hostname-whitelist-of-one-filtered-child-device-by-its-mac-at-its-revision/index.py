"""Firewall whitelist-set stop."""
import json
from agathodaimon import _envelope
from agathodaimon.lib.nftables_child_filter import MAX_INPUT_BYTES, dispatch, receipt


def main(argv=None):
    try:
        request = _envelope.read_fields('mac', 'hostnames', 'revision')
    except _envelope.EnvelopeError as exc:
        value = receipt("invalid", False, False, "Firewall envelope refused.", None, str(exc))
    else:
        if len(request.raw_envelope.encode("utf-8")) > MAX_INPUT_BYTES:
            value = receipt("invalid", False, False, "Firewall input refused.", None, "firewall-input-too-large")
        else:
            value = dispatch({"action": 'whitelist-set', **request.payload})
        value = _envelope.attach(value, request)
    print(json.dumps(value, separators=(",", ":"), sort_keys=True))
    return 0 if value.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
