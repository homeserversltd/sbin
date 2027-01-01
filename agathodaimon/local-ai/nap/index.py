"""Run one memory-maintenance pass as the account that owns the store."""
from __future__ import annotations

import argparse
import json
import os
import pwd
import subprocess
import time
from importlib import import_module
from pathlib import Path

from agathodaimon import _envelope
from agathodaimon.lib.local_ai import _optional_request
from agathodaimon._nidus.run import run as nidus_run

HERE = Path(__file__).resolve().parent
_PAYLOAD_FIELDS = ("dry-run", "user_id", "filter")


def resolve_paths(settings, profile, home):
    python = home / settings.get("python_by_profile", {}).get(profile, settings["python"])
    return python, home / settings["config"]


def dispatch(request=None, *, dry_run=False, user_id=None):
    if request is not None:
        # Refuse unknown payload fields rather than dropping a caller's dry-run
        # request and silently performing a write.
        source = request.value.get("payload") if request.envelope else request.value
        canonical_dry = request.payload.get("dry-run", False)
        if (not isinstance(source, dict) or set(source).difference(_PAYLOAD_FIELDS, {"flags"})
                or not isinstance(canonical_dry, bool)):
            return {"ok": False, "first_missing_signal": "nap-arguments-invalid"}
        dry_run = dry_run or canonical_dry
        user_id = request.payload.get("user_id", user_id)
    filter_spec = request.payload.get("filter") if request is not None else None
    filter_arg = ""
    if request is not None and filter_spec is not None:
        normalize_filter = import_module("agathodaimon.local-ai.nap.pass").normalize_filter
        try:
            filter_arg = json.dumps(normalize_filter(filter_spec), separators=(",", ":"))
        except ValueError:
            return _envelope.attach(
                {"ok": False, "first_missing_signal": "nap-arguments-invalid",
                 "judged": 0, "folded": 0, "stale": 0, "filtered": 0, "gist": 0},
                request,
            )
    started = time.monotonic()

    value = {"ok": False, "first_missing_signal": "nap-account-pass-unavailable",
             "judged": 0, "folded": 0, "stale": 0, "filtered": 0, "gist": 0}
    try:
        settings = json.loads((HERE.parent.parent / "defconfigs" / "local-ai-nap" / "profiles.json").read_text(encoding="utf-8"))
        profile = json.loads(_envelope.appliance_runtime_path("profile").read_text(encoding="utf-8"))["profile"]
        account = settings["accounts"][profile]
        identity = pwd.getpwnam(account)
        home = Path(identity.pw_dir)
        python, config = resolve_paths(settings, profile, home)
        if not python.is_file() or not config.is_file():
            raise ValueError("account-runtime-unavailable")
        if not isinstance(dry_run, bool) or (user_id is not None and (not isinstance(user_id, str) or not user_id.strip())):
            raise ValueError("nap-arguments-invalid")
        gist_every = settings.get("gist_every", 0)
        if type(gist_every) is not int or gist_every < 0:
            raise ValueError("nap-arguments-invalid")
        command = [str(python), "-E", "-s", "-B", "-m", "agathodaimon.local-ai.nap.pass",
                   str(config), str(settings["similarity_floor"]),
                   user_id or "", "dry" if dry_run else "write", str(gist_every), filter_arg]
        if os.geteuid() != identity.pw_uid:
            if os.geteuid() != 0:
                raise ValueError("account-switch-requires-root")
            command = ["/usr/sbin/runuser", "-u", account, "--", *command]

        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "MEM0_TELEMETRY": "false", "NO_PROXY": "*", "no_proxy": "*", "PYTHONDONTWRITEBYTECODE": "1"}
        result = nidus_run(command, cwd=HERE.parents[2], env=env, stdin=subprocess.DEVNULL,
                           discard_stderr=True, timeout=None)
        reply = json.loads(result.stdout)
        if not isinstance(reply, dict) or result.returncode and reply.get("ok") is not False:
            raise ValueError("account-pass-failed")
        value = reply
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if not dry_run and (value.get("ok") is not True or any(value.get(k, 0) for k in ("judged", "folded", "stale", "filtered", "gist"))):
        from agathodaimon._deed import send
        send("sbin", "nap", value.get("ok") is True, target="memory",
             duration_ms=int((time.monotonic() - started) * 1000))
    return _envelope.attach(value, request) if request is not None else value


def main(args=None):
    parser = argparse.ArgumentParser(prog="local-ai nap")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--user-id")
    try:
        options = parser.parse_args(args or [])
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        if exc.code != 2:
            raise
        print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-local-ai-nap-arguments-invalid",
                          "mutation_performed": False}))
        return 2
    try:
        request = _optional_request(*_PAYLOAD_FIELDS)
    except UnicodeDecodeError:
        raise  # transport failure, as with the former read before parsing
    except ValueError:
        print(json.dumps({"ok": False, "first_missing_signal": "nap-envelope-invalid"}))
        return 2
    value = dispatch(request, dry_run=options.dry_run, user_id=options.user_id)
    print(json.dumps(value, separators=(",", ":")))
    return 0 if value.get("ok") else 1
