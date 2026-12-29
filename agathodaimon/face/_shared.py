"""Compatibility imports for the FaceDoor operations and their shared helpers."""
from __future__ import annotations

import ast
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agathodaimon import _load_trace
from agathodaimon._envelope import EnvelopeError, Request, appliance_runtime_path, attach, read
from agathodaimon._nidus.lock import LockUnavailable, acquire_fd, release_fd
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt import emit

# Keep the legacy namespace, including private helpers used by callers.
from agathodaimon.face._applications import (
    _COMPONENT_CHOOSER, _COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE, _COMPONENT_CHOOSER_SCOPE,
    _component_chooser_accessibility_bus, _component_chooser_argv, _component_chooser_hypr_window,
    _component_chooser_kill_scope_cgroup, _component_chooser_launch, _component_chooser_pid,
    _component_chooser_scope_active, _component_chooser_scope_state, _component_chooser_stop,
    _component_chooser_sway_window, _component_chooser_window_reader, _lock_state, _pgrep,
    _runtime_lock, _toggle_component_chooser, _write_lock_state, app, bar,
)
from agathodaimon.face._capture import (
    _SCREENSHOT_CAPTURE_NAME, _SCREENSHOT_CREATE_CAPTURE, _SCREENSHOT_SATTY_WAITER,
    _SCREENSHOT_SWAPPY_WAITER, _SCREENSHOT_TRUNCATE_CAPTURE, _screenshot_area_geometry,
    _screenshot_capture_bytes, _screenshot_geometry_from_rect, _screenshot_hypr_geometry,
    _screenshot_owner_run_bytes, _screenshot_prepare_capture, _screenshot_satty_starts,
    _screenshot_spawn_with_fd, _screenshot_stop_process_group, _screenshot_sway_geometry,
    screenshot,
)
from agathodaimon.face._capture_env import (
    _screenshot_bus_path, _screenshot_external_socket, _screenshot_owner_environment,
    _screenshot_process_environments, _screenshot_runtime_socket, _screenshot_safe_runtime,
    _screenshot_systemd_environment, _screenshot_unique_value, _screenshot_utility,
)
from agathodaimon.face._dictation import (
    _DICTATE_PID, _DICTATE_PROMPT, _DICTATE_ROSTER_DOOR, _DICTATE_ROSTER_LIMIT,
    _DICTATE_ROSTER_NOUN, _DICTATE_ROSTER_SECONDS, _DICTATE_ROSTER_VERB, _DICTATE_STOP_SECONDS,
    _DICTATE_UPLOAD_SECONDS, _DICTATE_WAV, _dictate_file, _dictate_identity, _dictate_notice,
    _dictate_roster_seat, _dictate_spawn, _dictate_speech_server, _dictate_upload, dictate,
)
from agathodaimon.face._indicators import (
    _bars, _class_for, _cpu_percent, _disk_values, _item_name, _load_optional_json, _memory_values,
    _run_text, _temp_c, badge, meter, volume,
)
from agathodaimon.face._launcher import (
    DEFAULT_CACHE_STATE, _BASIC_VALUE, _BEARER_VALUE, _SECRET_ASSIGNMENT, _URL_USERINFO,
    _cache_input_observation, _safe_native_target, bounded_stderr_tail, launch, launcher_cache,
    launcher_cache_directory, refresh_launcher_cache,
)
from agathodaimon.lib.owner_session import (
    DEFAULT_OWNER_HOME, FaceError, OWNER_USER, owner_home, owner_run,
    owner_session_command, owner_session_environment, owner_spawn,
)
from agathodaimon.face._session import (
    _BENCHMARK_CONTEXT, _absolute_home,
    _benchmark_boot_entry, _benchmark_call, _benchmark_enabled, _carry_presentation_environment,
    _is_live_owned_socket, _owner, _owner_run, _owner_session_environment, _owner_systemctl,
    _owner_utility, _proc_sway_environments, _proc_sway_environments_observed,
    _process_boot_elapsed_ms, _require_string, _root_process_run, _runtime_dir,
    _runtime_socket_candidates, _runuser_command, _socket_path, _systemctl_environment,
    _systemctl_environment_observed, _volume_owner_switch, invoke, read_payload,
)
from agathodaimon.face._sway import (
    _SWAY_IPC_HEADER_SIZE, _SWAY_IPC_MAGIC, _SWAY_IPC_MAX_REPLY_BYTES, _SWAY_IPC_TIMEOUT_SECONDS,
    _sway_command, _sway_ipc_exchange, _sway_ipc_read_exact, _sway_json, fetch, focus, workspace,
)
