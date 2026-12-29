"""Caduceus desktop launcher-cache actuator."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from importlib import import_module
from io import StringIO
from pathlib import Path
from typing import Sequence

if __name__ == "__main__" and not __package__:
    # Preserve direct script invocation without mutating the stop import path.
    shelf = next(parent for parent in Path(__file__).resolve().parents
                 if parent.name == "agathodaimon" and (parent / "cli.py").is_file())
    os.chdir(shelf.parent)
    os.execv(sys.executable, [sys.executable, "-E", "-s", "-B", "-m",
                             "agathodaimon.settings.default-apps.desktop-cache.index", *sys.argv[1:]])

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
            first_missing_signal=str(error),
            state_schema=SCHEMA,
        )
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agathodaimon-desktop-cache")
    sub = parser.add_subparsers(dest="command", required=True)
    refresh_parser = sub.add_parser("refresh")
    refresh_parser.add_argument("--user", default="owner")
    refresh_parser.add_argument(
        "--domain",
        action="append",
        required=True,
        type=_domain,
        metavar="DOMAIN[:optional]",
        help=f"repeatable; one of {', '.join(DOMAINS)}; append :optional when absence is allowed",
    )
    # Keep the front door's transition retry (including argparse help) without argv.
    argument_sets = [argv]
    if argv == [] and isinstance(sys.stdin, StringIO):
        from agathodaimon._envelope import SCHEMA as STAFF_SCHEMA

        try:
            request = json.loads(sys.stdin.getvalue())
        except (ValueError, RecursionError):
            request = None
        if isinstance(request, dict) and request.get("schema") == STAFF_SCHEMA:
            transition, payload = request.get("transition"), request.get("payload")
            supplied = payload.get("args") if isinstance(payload, dict) else None
            explicit_args = isinstance(supplied, list) and all(isinstance(arg, str) for arg in supplied)
            if isinstance(transition, str) and not explicit_args:
                argument_sets.append([transition.rstrip("/").rsplit("/", 1)[-1]])
    for arguments in argument_sets:
        try:
            args = parser.parse_args(arguments)
            break
        except SystemExit as exc:
            if exc.code == 0:
                return 0
            if exc.code != 2:
                raise
    else:
        print(json.dumps({"ok": False, "firstMissingSignal": "agathodaimon-settings-default-apps-desktop-cache-arguments-invalid",
                          "mutationPerformed": False}))
        return 2
    return _emit(lambda: refresh(args.user, args.domain))


if __name__ == "__main__":
    raise SystemExit(main())
