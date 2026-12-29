"""Put a named value into Keyman from an envelope or flat JSON request."""
from __future__ import annotations

import json
import time

from agathodaimon._envelope import EnvelopeError, SECRET_FIELD_INVALID, read
from agathodaimon._nidus.receipt import stamp_receipt
from agathodaimon.lib.keyman_custody import put_secret
from agathodaimon.lib.keyman_custody.secrets import put_request_refusal

_BAND = "keyman/secret/put"
_MAX_INPUT = 16384


def main(argv=None, *, band=_BAND):
    started = time.monotonic()
    try:
        request = read(known_fields=("name", "about", "value"),
                       secret_bytes=("value",), max_input_bytes=_MAX_INPUT, quiet_on_tty=True)
    except EnvelopeError as error:
        receipt = put_request_refusal(value_invalid=str(error) == SECRET_FIELD_INVALID, started=started)
    else:
        name, about = (request.payload.get(key) for key in ("name", "about"))
        receipt = put_secret(name, about, request.secret_bytes.get("value"), started=started)
    print(json.dumps(stamp_receipt(receipt, band), separators=(",", ":")))
    return 0 if receipt["ok"] else 1
