"""Set the Git author name and email for the Hermes and owner accounts."""
from __future__ import annotations

from importlib import import_module
import subprocess
import time

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.receipt_fields import nullable_signal

_common = import_module("agathodaimon.hermes.git-identity._common")


def main(arguments=None):
    started = time.monotonic()
    files: list[str] = []
    receipt = {"ok": False, "name": "", "email": "", "mutation_performed": False, "files": files}
    try:
        payload = _envelope.read_fields("name", "email").payload
        name, email = _common.validate(payload.get("name"), payload.get("email"))
    except _common.InvalidIdentity as exc:
        return emit(dict(receipt, first_missing_signal=nullable_signal(str(exc))))
    except (_envelope.EnvelopeError, RecursionError):
        return emit(dict(receipt, first_missing_signal="git-identity-input-invalid"))

    receipt.update(name=name, email=email)
    try:
        _common.write_identity(_common.root(), name, email, files)
    except (OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError):
        receipt["first_missing_signal"] = "git-identity-write-failed"
    else:
        receipt.update(ok=True, first_missing_signal=None)
    receipt["mutation_performed"] = bool(files)
    send("sbin", "hermes-git-identity-set", receipt["ok"], target="git-identity",
         duration_ms=int((time.monotonic() - started) * 1000), signal=receipt["first_missing_signal"])
    return emit(receipt)