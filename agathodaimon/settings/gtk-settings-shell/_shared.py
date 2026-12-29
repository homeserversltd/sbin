"""Launch the settings program in the owner's existing Wayland session."""
from pathlib import Path

from agathodaimon.lib.owner_session import (
    DEFAULT_OWNER_HOME, FaceError, owner_session_environment, owner_spawn,
)

CLI = "/usr/local/sbin/agathodaimon/cli.py"


def launch(argv):
    environment, _source = owner_session_environment(
        home=Path(DEFAULT_OWNER_HOME), discover=True, require_wayland=True,
        prefer_direct_keys=("WAYLAND_DISPLAY",),
    )
    process, early_exit = owner_spawn(argv, environment)
    return {"ok": True, "launched": True, "detached": True,
            "pid": process.pid, "early_exit": early_exit, "firstMissingSignal": "none"}
