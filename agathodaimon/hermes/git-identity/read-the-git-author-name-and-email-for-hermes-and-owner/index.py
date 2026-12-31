"""Read the Git author name and email for the Hermes and owner accounts."""
from __future__ import annotations

from importlib import import_module
import subprocess

from agathodaimon import _envelope
from agathodaimon._nidus.receipt import emit
from agathodaimon._nidus.receipt_fields import nullable_signal

_common = import_module("agathodaimon.hermes.git-identity._common")


def main(arguments=None):
    try:
        _envelope.read(quiet_on_tty=True)
        root = _common.root()
        hermes, owner = (_common.read_identity(root, user) for user in _common.ACCOUNTS)
        signal = "none"
    except (OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError):
        hermes = owner = dict.fromkeys(_common.FIELDS, "")
        signal = "git-identity-read-failed"
    return emit({
        "ok": signal == "none",
        "name": hermes["name"] or owner["name"],
        "email": hermes["email"] or owner["email"],
        "hermes": hermes,
        "owner": owner,
        "first_missing_signal": nullable_signal(signal),
    })