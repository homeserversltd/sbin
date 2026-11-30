"""Name a program without executing the command and pick its launcher."""
from __future__ import annotations

import grp
import importlib.util
import json
import os
import pwd
import re
import shlex
import shutil
import stat
from pathlib import Path

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.write import WriteError, write
from agathodaimon.settings import _programs, _shared


DOMAINS = (("desktop-entry-database", False), ("kde-kservice", True), ("wofi-drun", True))


def _refresh():
    path = Path(__file__).parents[1] / "desktop-cache" / "index.py"
    spec = importlib.util.spec_from_file_location("_default_apps_cache", path)
    if spec is None or spec.loader is None:
        raise ValueError("desktop-cache-unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    answer = module.refresh(_shared.OWNER_USER, DOMAINS, home=_shared.home())
    if not answer.get("ok"):
        raise ValueError(answer.get("firstMissingSignal") or "desktop-cache-failed")


def _launcher_path(directory, slug, name, command):
    for suffix in ("", *[f"-{n}" for n in range(2, 10)]):
        path = directory / f"hs-{slug}{suffix}.desktop"
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return path, False
        if not stat.S_ISREG(metadata.st_mode):
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        if ("X-Homeserver-Staff=default-apps" in lines and
                "Name=" + name in lines and "Exec=" + command in lines):
            return path, True
    raise ValueError("launcher-not-ours:" + f"hs-{slug}-9.desktop")


def _validate(payload):
    row, name, command = (payload.get(key) for key in ("row", "name", "command"))
    terminal = payload.get("terminal", False)
    if not isinstance(row, str) or row not in _programs.ROWS:
        raise ValueError("unknown-row")
    if not isinstance(name, str) or not 1 <= len(name) <= 80 or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name):
        raise ValueError("invalid:name")
    if (not isinstance(command, str) or not 1 <= len(command) <= 1024 or
            any(c in command for c in "\x00\r\n") or not isinstance(terminal, bool)):
        raise ValueError("invalid:command")
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        raise ValueError("invalid:command") from None
    if not words or not words[0]:
        raise ValueError("invalid:command")
    program = words[0]
    if os.path.isabs(program):
        found = os.path.isfile(program) and os.access(program, os.X_OK)
    elif "/" in program:
        found = False
    else:
        home = _shared.home()
        found = shutil.which(program, path=f"/usr/local/bin:/usr/bin:/bin:{home}/.local/bin:{home}/bin") is not None
    if not found:
        raise ValueError("program-not-found")
    return row, name, command, terminal, program


def _add(payload, receipt):
    from agathodaimon.settings import _program_pick

    row, name, command, terminal, program = _validate(payload)
    kind = _programs.KINDS[row]
    primary = kind["primary"]
    if not re.search(r"%[fFuU]", command):
        command += " %u" if primary.startswith("x-scheme-handler/") else " %f"
    kinds = kind["kinds"]
    if kinds is None:
        kinds = _programs.probe("family", {"prefix": kind["family"]})["types"]
    kinds = list(dict.fromkeys([primary, *kinds]))
    slug = re.sub(r"[^a-z0-9]+", "-", Path(program).name.lower()).strip("-") or "program"
    directory = _shared.home() / ".local/share/applications"
    path, reused = _launcher_path(directory, slug, name, command)
    program_id = path.name
    if reused:
        _refresh()
        answer = _programs.probe("check", {"id": program_id})
        if not answer.get("loads") or primary not in answer.get("types", []):
            raise ValueError("program-not-installed:" + row)
        _program_pick.pick(row, program_id, receipt)
        return program_id, name, False
    content = ("[Desktop Entry]\nType=Application\n" + f"Name={name}\nExec={command}\n" +
               "MimeType=" + ";".join(kinds) + ";\nNoDisplay=true\n" +
               f"Terminal={'true' if terminal else 'false'}\nX-Homeserver-Staff=default-apps\n")
    account = pwd.getpwnam(_shared.OWNER_USER)
    group = grp.getgrgid(account.pw_gid).gr_name
    directory.mkdir(parents=True, exist_ok=True)

    def check():
        if path.exists() or path.is_symlink():
            raise ValueError("launcher-not-ours:" + path.name)

    def verify():
        _refresh()
        answer = _programs.probe("check", {"id": program_id})
        if not answer.get("loads") or primary not in answer.get("types", []):
            raise ValueError("program-not-installed:" + row)

    try:
        write([{"path": path, "candidate": content.encode("utf-8"), "owner": (account.pw_name, group), "mode": 0o644}],
              check=check, verify=verify, readback=lambda: _program_pick.pick(row, program_id, receipt))
    except WriteError as error:
        if error.restore_errors:
            raise ValueError("launcher-restore-failed") from error
        try:
            _refresh()
        except Exception:
            raise ValueError("desktop-cache-restore-failed") from error
        if isinstance(error.cause, ValueError):
            raise error.cause from error
        raise ValueError("launcher-write-failed") from error
    return program_id, name, True


def main(argv=None):
    try:
        request = read(known_fields=("row", "name", "command", "terminal"), secret=("name", "command"))
        source = request.value.get("payload", {}) if request.envelope else request.value
        if not isinstance(source, dict):
            source = {}
        rejected = next((key for key in source if key not in request.payload), None)
        if rejected is not None:
            result = {"ok": False, "firstMissingSignal": "unknown-field:" + rejected, "mutationPerformed": False}
        elif not source:
            result = {"ok": False, "firstMissingSignal": "no-fields-supplied", "mutationPerformed": False}
        else:
            receipt = _shared.Receipt("default-apps", ["add"])
            try:
                program_id, name, placed = _add(request.payload, receipt)
                changed = placed or receipt.changed
                result = receipt.finish(True, changed)
                result.update(program={"value": program_id, "label": name, "icon": None}, mutationPerformed=changed)
            except Exception as error:
                signal = str(error) if isinstance(error, ValueError) else "launcher-failed"
                result = receipt.finish(False, False, signal)
                result["mutationPerformed"] = False
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "firstMissingSignal": str(error), "mutationPerformed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
