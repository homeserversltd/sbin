"""Shared owner-session discovery, command routing, and screen supervision."""

from ._desktop import OWNER_HOME, OWNER_SESSION_TOOLS, desktop_tool_command
from ._screen_supervisor import ScreenSupervisor
from ._session import (
    DEFAULT_OWNER_HOME, FaceError, OWNER_USER, owner_home, owner_run,
    owner_session_command, owner_session_environment, owner_spawn,
)
# Legacy Face and display facades keep these exact bindings, without importing
# the implementation modules of this band directly.
from ._session import (
    _absolute_home, _carry_presentation_environment, _is_live_owned_socket, _owner,
    _owner_run, _owner_session_environment, _owner_systemctl, _proc_sway_environments,
    _proc_sway_environments_observed, _runtime_dir, _runtime_socket_candidates,
    _runuser_command, _socket_path, _systemctl_environment, _systemctl_environment_observed,
    _volume_owner_switch,
)
from ._sway import (
    COMMAND_TIMEOUT, MAX_COMMAND_BYTES, MAX_ENV_BYTES, MAX_PROC_SCAN, MAX_RUNTIME_ENTRIES, OWNER,
    _owner_processes, _owner_uid, _process_coordinates, _socket_is_owned, _sway_socket_for,
    bounded_command, select_backend, sway_argv,
)

__all__ = [
    "DEFAULT_OWNER_HOME", "FaceError", "OWNER_HOME", "OWNER_SESSION_TOOLS", "OWNER_USER",
    "ScreenSupervisor", "bounded_command", "desktop_tool_command", "owner_home", "owner_run",
    "owner_session_command", "owner_session_environment", "owner_spawn", "select_backend", "sway_argv",
]
