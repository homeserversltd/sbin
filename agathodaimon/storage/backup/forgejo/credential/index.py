"""Owner-scoped Forgejo Git credential-helper actuator."""
from __future__ import annotations

import json
import os
import re
import sys
from io import SEEK_END, StringIO
from pathlib import Path
from typing import Sequence

from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential
from agathodaimon._nidus.receipt_fields import nullable_signal

DEFAULT_TOKEN_FILE = "/home/owner/.ssh/forgejo-token"
VAULT_TOKEN_FILE = Path("/vault/.keys/forgejo_token.key")
MISSING_CREDENTIAL = "forgejo-token-missing-or-incomplete"


def token_file() -> Path:
    return Path(os.environ.get("CADUCEUS_FORGEJO_TOKEN_FILE", DEFAULT_TOKEN_FILE))


def _credentials() -> dict[str, str] | None:
    values = {}
    try:
        for line in token_file().read_text(encoding="utf-8").splitlines():
            if line.startswith("FORGEJO_USERNAME="):
                values["username"] = line.split("=", 1)[1]
            elif line.startswith("FORGEJO_TOKEN="):
                values["password"] = line.split("=", 1)[1]
    except (OSError, UnicodeError):
        return None
    return values if values.get("username") and values.get("password") else None


def get() -> int:
    vault_present = False
    if "CADUCEUS_FORGEJO_TOKEN_FILE" not in os.environ and os.geteuid() == 0:
        try:
            VAULT_TOKEN_FILE.lstat()
            vault_present = True
        except FileNotFoundError:
            pass
        except OSError:
            print(MISSING_CREDENTIAL, file=sys.stderr)
            return 1
    if vault_present:
        username = password = None
        try:
            username, password = export_credential("forgejo_token")
            if (not username or not password or any(c in username or c in password for c in (0, 10, 13))):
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
    values = _credentials()
    if values is None:
        print(MISSING_CREDENTIAL, file=sys.stderr)
        return 1
    print(f"username={values['username']}\npassword={values['password']}")
    return 0


def _refuse(signal: str) -> int:
    print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(signal)}))
    return 1


def _legacy_hand_without_input() -> bool:
    # cli.py loads a legacy hand stop before it installs the generated
    # envelope. Preserve only the original no-input bit, not request bytes.
    if sys.argv[1:] not in (["storage", "backup", "forgejo", "credential"],
                            ["storage", "backup", "forgejo", "credential", "get"]):
        return False
    stream = sys.stdin
    if stream.isatty():
        return True
    if not isinstance(stream, StringIO):
        return False
    position = stream.tell()
    try:
        return stream.seek(0, SEEK_END) == 0
    finally:
        stream.seek(position)


_HAND_WITHOUT_INPUT = _legacy_hand_without_input()


def _local_get_input() -> bool:
    # Git helper input is key=value lines, never an envelope or JSON object.
    if sys.stdin.isatty():
        return True
    if not isinstance(sys.stdin, StringIO):
        return False
    raw = sys.stdin.getvalue()
    if len(raw) > 65536:
        return False
    return all(re.fullmatch(r"[A-Za-z0-9_.\[\]-]+=[^\r\n]*", line)
               for line in raw.splitlines() if line)


def main(argv: Sequence[str] | None = None) -> int:
    words = sys.argv[1:]
    slash = words == ["storage/backup/forgejo/credential"]
    args = list(([] if slash else words) if argv is None else argv)
    try:
        local = ((slash or words in (["storage", "backup", "forgejo", "credential"],
                                     ["storage", "backup", "forgejo", "credential", "get"]))
                 and sys.stdout.fileno() == sys.__stdout__.fileno())
    except (AttributeError, OSError, ValueError):
        local = False
    if not local:
        return _refuse("local-cli-required")
    if not slash:
        # The front door can also pass payload.args to main; that is not Git argv.
        if args == ["get"] and words[-1:] == ["get"] and _local_get_input():
            return get()
        if sys.stdin.isatty():
            return _refuse("forgejo-credential-arguments-invalid") if args else get()
        if not args and _HAND_WITHOUT_INPUT:
            return get()

    from agathodaimon import _envelope

    try:
        request = _envelope.read(max_input_bytes=65536)
    except _envelope.EnvelopeError as exc:
        cause = exc.__cause__
        if not slash and not args and isinstance(cause, json.JSONDecodeError) and cause.doc == "":
            return get()
        return _refuse("invalid-envelope-json" if slash and str(exc) == "invalid JSON" else str(exc))
    except (ValueError, RecursionError):
        return _refuse("invalid-envelope-json" if slash else "invalid JSON")

    if slash and args:
        return _refuse("forgejo-credential-arguments-invalid")
    # Request.payload is a projection; inspect the actual payload because
    # no member, even one the projection omits, belongs to this request.
    payload = request.value.get("payload") if request.envelope else request.value
    if payload is not None and payload != {}:
        return _refuse("forgejo-credential-payload-not-empty")
    if args:
        return _refuse("forgejo-credential-arguments-invalid")
    return get() if slash else _refuse("local-cli-required")


if __name__ == "__main__":
    raise SystemExit(main())
