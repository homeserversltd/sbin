"""Select the owner’s desktop tool session for staff commands."""
from __future__ import annotations

import os
import pwd
from pathlib import Path
from typing import Sequence

from agathodaimon._nidus.privilege import account_switch_prefix
from ._session import DEFAULT_OWNER_HOME, OWNER_USER

OWNER_HOME = Path(DEFAULT_OWNER_HOME)
OWNER_SESSION_TOOLS = {"pactl", "wpctl", "pw-dump", "hyprctl", "dunstctl", "xdg-settings", "gsettings", "pw-play", "paplay"}


def desktop_tool_command(argv: Sequence[str]) -> tuple[list[str], dict[str, str] | None]:
    command_argv = list(argv)
    if os.geteuid() != 0 or not command_argv or command_argv[0] not in OWNER_SESSION_TOOLS:
        return command_argv, None
    account = pwd.getpwnam(OWNER_USER)
    if os.geteuid() == account.pw_uid:
        return command_argv, None
    owner_uid = account.pw_uid
    environment = os.environ.copy()
    environment["XDG_RUNTIME_DIR"] = f"/run/user/{owner_uid}"
    environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{owner_uid}/bus"
    environment["HOME"] = str(OWNER_HOME)
    environment.update(USER=account.pw_name, LOGNAME=account.pw_name, SHELL=account.pw_shell)
    return [*account_switch_prefix(account, runuser="runuser"), *command_argv], environment
