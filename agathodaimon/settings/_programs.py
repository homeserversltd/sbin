"""Owner-session platform program discovery for default applications."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path

from agathodaimon._nidus.privilege import account_switch_prefix
from agathodaimon._nidus.run import run
from agathodaimon._nidus.unit import systemctl
from agathodaimon.settings import _shared

ROWS = (
    "browser", "mail", "photos", "music", "video", "documents", "spreadsheets", "presentations",
    "pdf_viewer", "text_editor", "file_manager", "archive_manager", "terminal",
)
KINDS = {
    "browser": {"primary": "x-scheme-handler/https", "kinds": ["x-scheme-handler/http", "x-scheme-handler/https", "text/html", "application/xhtml+xml"], "family": None, "category": "WebBrowser"},
    "mail": {"primary": "x-scheme-handler/mailto", "kinds": ["x-scheme-handler/mailto"], "family": None, "category": "Email"},
    "documents": {
        "primary": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "kinds": ["application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                  "application/vnd.oasis.opendocument.text", "application/msword", "application/rtf", "text/rtf"],
        "family": None, "category": "WordProcessor",
    },
    "spreadsheets": {
        "primary": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "kinds": ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                  "application/vnd.oasis.opendocument.spreadsheet", "application/vnd.ms-excel", "text/csv"],
        "family": None, "category": "Spreadsheet",
    },
    "presentations": {
        "primary": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "kinds": ["application/vnd.openxmlformats-officedocument.presentationml.presentation",
                  "application/vnd.oasis.opendocument.presentation", "application/vnd.ms-powerpoint"],
        "family": None, "category": "Presentation",
    },
    "music": {"primary": "audio/mpeg", "kinds": None, "family": "audio/", "category": "Audio"},
    "video": {"primary": "video/mp4", "kinds": None, "family": "video/", "category": "Video"},
    "photos": {"primary": "image/jpeg", "kinds": None, "family": "image/", "category": "Viewer"},
    "text_editor": {"primary": "text/plain", "kinds": ["text/plain", "text/markdown", "text/x-markdown", "application/x-markdown", "application/json", "application/xml", "text/xml", "application/x-yaml", "application/toml", "text/x-python", "text/x-python3", "application/x-shellscript", "text/x-shellscript", "text/x-csrc", "text/x-chdr", "text/x-c++src", "text/x-rust", "text/x-go", "text/javascript", "text/css", "text/x-log"], "family": None, "category": "TextEditor"},
    "terminal": {"primary": "application/x-terminal", "kinds": ["application/x-terminal"], "family": None, "category": "TerminalEmulator"},
    "file_manager": {"primary": "inode/directory", "kinds": ["inode/directory"], "family": None, "category": "FileManager"},
    "archive_manager": {"primary": "application/zip", "kinds": ["application/zip", "application/x-tar", "application/gzip", "application/x-compressed-tar", "application/x-xz-compressed-tar", "application/x-bzip2-compressed-tar", "application/x-zstd-compressed-tar", "application/x-7z-compressed", "application/x-xz", "application/x-bzip2", "application/zstd", "application/vnd.rar"], "family": None, "category": "Archiving"},
    "pdf_viewer": {"primary": "application/pdf", "kinds": ["application/pdf", "application/epub+zip"], "family": None, "category": "Viewer"},
}


class ProbeError(ValueError):
    pass


def _owner():
    try:
        account = pwd.getpwnam(_shared.OWNER_USER)
    except KeyError as exc:
        raise ProbeError("programs-probe-failed:owner-not-found") from exc
    if os.geteuid() not in (0, account.pw_uid):
        raise ProbeError("programs-probe-failed:not-owner")
    return account


def _environment(account):
    env = os.environ.copy()
    for key in ("XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS", "XDG_CONFIG_DIRS", "LANG", "PATH"):
        env.pop(key, None)
    env["PATH"] = os.defpath
    home = _shared.home()
    runtime = f"/run/user/{account.pw_uid}"
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_DATA_HOME=str(home / ".local/share"), XDG_RUNTIME_DIR=runtime,
               DBUS_SESSION_BUS_ADDRESS=f"unix:path={runtime}/bus", LANG="C.UTF-8")
    prefix = []
    if os.geteuid() != account.pw_uid:
        prefix = account_switch_prefix(account)
        env.update(USER=account.pw_name, LOGNAME=account.pw_name, SHELL=account.pw_shell)

    def runner(argv):
        return run([*prefix, *argv], timeout=8, env=env)

    try:
        result = systemctl("--user", "show-environment", runner=runner)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                key, sep, value = line.partition("=")
                if sep and key in ("LANG", "PATH", "XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS", "XDG_CONFIG_DIRS") and value:
                    env[key] = value
    except subprocess.TimeoutExpired as exc:
        raise ProbeError("programs-probe-failed:session-timeout") from exc
    except OSError:
        pass
    return env


def probe(op, request, timeout=20):
    account = _owner()
    env = _environment(account)
    prefix = account_switch_prefix(account) if os.geteuid() != account.pw_uid else []
    command = prefix + ["/usr/bin/python3", "-I", str(Path(__file__).with_name("_programs_owner.py"))]
    try:
        completed = run(command, input=json.dumps({**request, "op": op}), env=env, timeout=timeout, kill_group=True)
        if completed.returncode:
            raise ProbeError(f"programs-probe-failed:exit-{completed.returncode}")
        answer = json.loads(completed.stdout)
        if not isinstance(answer, dict):
            raise ValueError("answer-not-object")
        if op == "effective":
            xdg = {}
            for kind in request.get("types", []):
                result = run(prefix + ["xdg-mime", "query", "default", kind], env=env, timeout=5, kill_group=True)
                if result.returncode:
                    raise ProbeError(f"programs-probe-failed:xdg-mime-exit-{result.returncode}")
                xdg[kind] = result.stdout.strip() or None
            answer["xdg"] = xdg
        return answer
    except ProbeError:
        raise
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as exc:
        raise ProbeError(f"programs-probe-failed:{type(exc).__name__}") from exc


def current_lines():
    mapping = {}
    active = False
    for line in _shared.ini_read(_shared.paths()["default-apps"]):
        text = line.strip()
        if text.startswith("["):
            active = text == "[Default Applications]"
        elif active and "=" in text and not text.startswith(("#", ";")):
            key, value = text.split("=", 1)
            mapping[key.strip()] = [item.strip() for item in value.split(";") if item.strip()]
    return mapping


def read_programs():
    lines = current_lines()
    rows = {row: {**KINDS[row], "line": lines.get(KINDS[row]["primary"], [])} for row in ROWS}
    return probe("read", {"rows": rows})


def native_tool():
    account = _owner()
    env = _environment(account)
    if not shutil.which("kcmshell6", path=env.get("PATH", os.defpath)):
        return False
    root = Path("/usr/lib")
    return any(path.is_file() for path in root.glob("*/qt6/plugins/plasma/kcms/systemsettings/kcm_componentchooser.so")) or (root / "qt6/plugins/plasma/kcms/systemsettings/kcm_componentchooser.so").is_file()
