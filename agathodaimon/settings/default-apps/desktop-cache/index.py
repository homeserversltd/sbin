"""Caduceus desktop launcher-cache actuator."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from importlib import import_module
from pathlib import Path
from typing import Sequence

if __name__ == "__main__" and not __package__:
    # Preserve direct script invocation without mutating the stop import path.
    shelf = next(parent for parent in Path(__file__).resolve().parents
                 if parent.name == "agathodaimon" and (parent / "cli.py").is_file())
    os.chdir(shelf.parent)
    os.execv(sys.executable, [sys.executable, "-E", "-s", "-B", "-m",
                             "agathodaimon.settings.default-apps.desktop-cache.index", *sys.argv[1:]])

from agathodaimon import _envelope
from agathodaimon._nidus.receipt_fields import nullable_signal

_cache = import_module("agathodaimon.settings.default-apps._cache")
DOMAINS = _cache.DOMAINS
SCHEMA = _cache.SCHEMA
DesktopCacheError = _cache.DesktopCacheError
receipt = _cache.receipt
refresh = _cache.refresh
_domain = _cache._domain


def _emit(call) -> int:
    try:
        value = call()
    except (DesktopCacheError, OSError, subprocess.SubprocessError) as error:
        value = receipt(
            "invalid",
            ok=False,
            changed=False,
            first_missing_signal=nullable_signal(str(error)),
            state_schema=SCHEMA,
        )
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1


def _arguments_invalid() -> int:
    print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-settings-default-apps-desktop-cache-arguments-invalid",
                      "mutation_performed": False}))
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agathodaimon-desktop-cache")
    parser.add_argument("--user", default="owner")
    parser.add_argument(
        "--domain",
        action="append",
        required=True,
        type=_domain,
        metavar="DOMAIN[:optional]",
        help=f"repeatable; one of {', '.join(DOMAINS)}; append :optional when absence is allowed",
    )
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments in (["--help"], ["-h"], ["refresh", "--help"], ["refresh", "-h"]):
        parser.print_help()
        return 0
    try:
        request = _envelope.read(known_fields=("user", "domain", "args"), quiet_on_tty=True)
    except _envelope.EnvelopeError as error:
        cause = error.__cause__
        if not isinstance(cause, json.JSONDecodeError) or cause.doc.strip():
            return _arguments_invalid()
        request = None
    payload = request.payload if request else {}
    if "user" in payload or "domain" in payload:
        user, domains = payload.get("user", "owner"), payload.get("domain")
        if isinstance(domains, str):
            domains = [domains]
        if (not isinstance(user, str) or not user or not isinstance(domains, list)
                or not domains or not all(isinstance(domain, str) for domain in domains)):
            return _arguments_invalid()
        try:
            declarations = [_domain(domain) for domain in domains]
        except argparse.ArgumentTypeError:
            return _arguments_invalid()
        return _emit(lambda: refresh(user, declarations))
    arguments = payload.get("args", arguments)
    if not isinstance(arguments, list) or not all(isinstance(arg, str) for arg in arguments):
        return _arguments_invalid()
    if arguments[:1] == ["refresh"]:
        arguments = arguments[1:]
    try:
        args = parser.parse_args(arguments)
    except SystemExit as exc:
        return 0 if exc.code == 0 else _arguments_invalid()
    return _emit(lambda: refresh(args.user, args.domain))


if __name__ == "__main__":
    raise SystemExit(main())
