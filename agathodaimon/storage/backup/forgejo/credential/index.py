"""Owner-scoped Forgejo Git credential-helper actuator."""
from __future__ import annotations

import json
import sys
from typing import Sequence

from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential
from agathodaimon._nidus.receipt_fields import nullable_signal

MISSING_CREDENTIAL = "forgejo-token-missing-or-incomplete"


def get() -> int:
    username = password = None
    try:
        username, password = export_credential("forgejo_token")
        if not username or not password or any(c in username or c in password for c in (0, 10, 13)):
            raise ValueError("credential-invalid")
        output = sys.__stdout__.buffer
        output.write(b"username=")
        output.write(username)
        output.write(b"\npassword=")
        output.write(password)
        output.write(b"\n")
        output.flush()
        return 0
    except (KeymanExportError, OSError, ValueError):
        print(MISSING_CREDENTIAL, file=sys.stderr)
        return 1
    finally:
        for value in (username, password):
            if value is not None:
                value[:] = b"\0" * len(value)


def _refuse(signal: str) -> int:
    print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(signal)}))
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    try:
        local = (sys.argv[1:] == ["storage/backup/forgejo/credential"]
                 and sys.stdout.fileno() == sys.__stdout__.fileno())
    except (AttributeError, OSError, ValueError):
        local = False
    if not local:
        return _refuse("local-cli-required")

    from agathodaimon import _envelope

    try:
        request = _envelope.read(max_input_bytes=65536)
    except _envelope.EnvelopeError as exc:
        return _refuse("invalid-envelope-json" if str(exc) == "invalid JSON" else str(exc))
    except (ValueError, RecursionError):
        return _refuse("invalid-envelope-json")

    if argv:
        return _refuse("forgejo-credential-arguments-invalid")
    # Inspect the actual payload, including members omitted by the projection.
    payload = request.value.get("payload") if request.envelope else request.value
    if payload is not None and payload != {}:
        return _refuse("forgejo-credential-payload-not-empty")
    return get()


if __name__ == "__main__":
    raise SystemExit(main())
