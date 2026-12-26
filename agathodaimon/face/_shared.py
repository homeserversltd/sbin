from __future__ import annotations

import ast
import fcntl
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
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt import emit

OWNER_USER = "owner"
DEFAULT_OWNER_HOME = "/home/owner"
DEFAULT_CACHE_STATE = "Different"
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|access[_-]?key|credential|pin)\b"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_BEARER_VALUE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_BASIC_VALUE = re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]+")
_URL_USERINFO = re.compile(r"(?i)(https?://)[^\s/@]+@")


class FaceError(ValueError):
    def __init__(self, signal: str, **fields: Any):
        super().__init__(signal)
        self.signal = signal
        self.fields = fields


_SWAY_IPC_MAGIC = b"i3-ipc"
_SWAY_IPC_HEADER_SIZE = 14
_SWAY_IPC_MAX_REPLY_BYTES = 16 * 1024 * 1024
_SWAY_IPC_TIMEOUT_SECONDS = 8.0
# Compatibility adapters: the sole clocks and ContextVar live in _load_trace.
_BENCHMARK_CONTEXT = _load_trace.BENCHMARK_CONTEXT
_benchmark_enabled = _load_trace.benchmark_enabled
_process_boot_elapsed_ms = _load_trace.process_boot_elapsed_ms
_benchmark_call = _load_trace.benchmark_call
_benchmark_boot_entry = _load_trace.benchmark_boot_entry


def read_payload() -> Request:
    """Read the public envelope and select the fields used by FaceDoor verbs."""
    return read(known_fields=("payload", "direction", "action", "desktop_id", "menu", "id", "kind", "step", "carry", "ring", "mode"))


def invoke(verb: str, operation: Callable[[dict[str, Any]], Mapping[str, Any]]) -> int:
    """Emit one transient receipt through the shared trace/timing scope."""
    request: Request | None = None
    trace: _load_trace.InvocationHandle | None = None
    benchmark_report: dict[str, Any] | None = None
    try:
        request = read_payload()
        with _load_trace.invocation(
            request.load_context,
            trace_present=request.load_context_present,
            benchmark=_benchmark_enabled(request),
            operation="agathodaimon.face.operation",
        ) as trace:
            try:
                if request.envelope:
                    payload = request.payload
                else:
                    primitive_payload = request.value.get("payload")
                    payload = dict(primitive_payload) if isinstance(primitive_payload, Mapping) else {}
                fields = dict(operation(payload))
                fields.setdefault("ok", True)
                fields.setdefault("firstMissingSignal", "none")
                receipt = {"verb": verb, **fields}
            except EnvelopeError as error:
                receipt = {"verb": verb, "ok": False, "firstMissingSignal": str(error)}
            except FaceError as error:
                receipt = {
                    "verb": verb,
                    "ok": False,
                    "firstMissingSignal": error.signal,
                    **error.fields,
                }
            except Exception:
                receipt = {"verb": verb, "ok": False, "firstMissingSignal": f"face-{verb}-operation-failed"}
            if trace is not None:
                trace.set_outcome("failed" if receipt.get("ok") is False else "ok")
                benchmark_report = trace.benchmark_report()
        if request is not None and trace is not None:
            request = replace(request, returned_load_context=trace.response_context())
    except EnvelopeError as error:
        receipt = {"verb": verb, "ok": False, "firstMissingSignal": str(error)}
    if request is not None:
        receipt = attach(receipt, request)
    if benchmark_report is not None:
        receipt["benchmark"] = benchmark_report
    return emit(receipt)


def _owner() -> pwd.struct_passwd:
    try:
        account = pwd.getpwnam(OWNER_USER)
    except KeyError:
        raise FaceError("owner-account-missing")
    if os.geteuid() not in (0, account.pw_uid):
        raise FaceError("owner-session-identity-refused")
    return account


def _absolute_home(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or "\x00" in value or any(part in {".", ".."} for part in value.split("/")):
        raise FaceError("launcher-home-invalid")
    return path.resolve(strict=False)


def owner_home() -> Path:
    return _absolute_home(os.environ.get("CADUCEUS_LAUNCHER_HOME", DEFAULT_OWNER_HOME))


def launcher_cache_directory(home: Path | None = None) -> Path:
    override = os.environ.get("CADUCEUS_LAUNCHER_CACHE_DIR")
    if override is not None:
        return _absolute_home(override)
    return (home or owner_home()) / ".cache"


def _runtime_dir(account: pwd.struct_passwd) -> Path:
    return Path(f"/run/user/{account.pw_uid}")


def _is_live_owned_socket(path: Path, account: pwd.struct_passwd, runtime: Path) -> bool:
    try:
        relative = path.relative_to(runtime)
        if not relative.parts or any(part in {".", ".."} for part in relative.parts):
            return False
        current = runtime
        runtime_stat = os.lstat(current)
        if not stat.S_ISDIR(runtime_stat.st_mode) or stat.S_ISLNK(runtime_stat.st_mode) or runtime_stat.st_uid != account.pw_uid:
            return False
        for part in relative.parts[:-1]:
            current = current / part
            metadata = os.lstat(current)
            if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode) or metadata.st_uid != account.pw_uid:
                return False
        metadata = os.lstat(path)
        if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != account.pw_uid:
            return False
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.25)
        try:
            probe.connect(str(path))
        finally:
            probe.close()
        return True
    except (OSError, ValueError):
        return False


def _socket_path(value: str, runtime: Path) -> Path | None:
    if not value or "\x00" in value:
        return None
    candidate = Path(value)
    if not candidate.is_absolute():
        if len(candidate.parts) != 1 or candidate.name in {".", ".."}:
            return None
        candidate = runtime / candidate
    try:
        candidate.relative_to(runtime)
    except ValueError:
        return None
    return candidate


def _runtime_socket_candidates(key: str, account: pwd.struct_passwd, runtime: Path) -> list[Path]:
    pattern = f"sway-ipc.{account.pw_uid}.*.sock" if key == "SWAYSOCK" else "wayland-*"
    try:
        candidates = sorted(runtime.glob(pattern))
    except OSError:
        return []
    return [candidate for candidate in candidates if _is_live_owned_socket(candidate, account, runtime)]


def _proc_sway_environments_observed(uid: int) -> tuple[list[tuple[str, dict[str, str]]], bool]:
    found: list[tuple[str, dict[str, str]]] = []
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return found, False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
            comm = (entry / "comm").read_text(encoding="utf-8").strip()
            command = (entry / "cmdline").read_bytes().split(b"\x00", 1)[0].decode("utf-8", "replace")
            # These compositors all publish the owner's Wayland/session keys.
            compositors = {"sway", "hyprland", "kwin_wayland"}
            if comm.lower() not in compositors and Path(command).name.lower() not in compositors:
                continue
            raw = (entry / "environ").read_bytes()
        except OSError:
            continue
        values: dict[str, str] = {}
        for item in raw.split(b"\x00"):
            if b"=" not in item:
                continue
            key, value = item.split(b"=", 1)
            try:
                values[key.decode("ascii")] = value.decode("utf-8")
            except UnicodeError:
                continue
        found.append((entry.name, values))
    return found, True


def _proc_sway_environments(uid: int) -> list[tuple[str, dict[str, str]]]:
    return _proc_sway_environments_observed(uid)[0]


def _runuser_command(command: Sequence[str], environment: Mapping[str, str]) -> tuple[list[str], dict[str, str]]:
    account = _owner()
    if os.geteuid() == account.pw_uid:
        return list(command), dict(environment)
    runuser = shutil.which("runuser") or "/usr/sbin/runuser"
    if not Path(runuser).is_file():
        raise FaceError("owner-runuser-unavailable")
    env_program = "/usr/bin/env"
    assignments = [f"{key}={value}" for key, value in sorted(environment.items())]
    return [runuser, "-u", OWNER_USER, "--", env_program, *assignments, *command], {"PATH": os.environ.get("PATH", os.defpath)}


def _systemctl_environment_observed(
    account: pwd.struct_passwd, home: Path, runtime: Path,
    *, keys: Sequence[str] = ("SWAYSOCK", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "PULSE_SERVER"),
) -> tuple[dict[str, str], bool]:
    environment = {
        "HOME": str(home), "USER": OWNER_USER, "LOGNAME": OWNER_USER,
        "PATH": os.environ.get("PATH", os.defpath), "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_STATE_HOME": str(home / ".local/state"),
    }
    bus = runtime / "bus"
    if _is_live_owned_socket(bus, account, runtime):
        environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"

    def runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        command, outer = _runuser_command(argv, environment)
        return nidus_run(command, timeout=2, env=outer)

    try:
        result = systemctl("--user", "show-environment", runner=runner)
    except (OSError, subprocess.SubprocessError, FaceError):
        return {}, False
    if result.returncode != 0:
        return {}, False
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in keys:
            if key not in ("SWAYSOCK", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "PULSE_SERVER"):
                if value.startswith("$'"):
                    try:
                        value = ast.literal_eval(value[1:])
                    except (SyntaxError, ValueError):
                        continue
                if not isinstance(value, str) or "\x00" in value:
                    continue
            values[key] = value
    return values, True


def _systemctl_environment(account: pwd.struct_passwd, home: Path, runtime: Path) -> dict[str, str]:
    return _systemctl_environment_observed(account, home, runtime)[0]


def _carry_presentation_environment(environment: dict[str, str]) -> list[str]:
    keys = (
        "QT_QPA_PLATFORM", "QT_QPA_PLATFORMTHEME", "QT_AUTO_SCREEN_SCALE_FACTOR",
        "QT_WAYLAND_DISABLE_WINDOWDECORATION", "XCURSOR_SIZE", "XDG_SESSION_TYPE",
        "XDG_SESSION_DESKTOP", "XDG_CURRENT_DESKTOP", "GDK_BACKEND", "GTK_USE_PORTAL",
        "SDL_VIDEODRIVER", "CLUTTER_BACKEND", "DISPLAY",
    )
    account = _owner()
    presentation, observed = _systemctl_environment_observed(
        account, Path(environment["HOME"]), _runtime_dir(account), keys=keys,
    )
    carried = {key: presentation[key] for key in keys if observed and key in presentation}
    environment.update(carried)
    return sorted(carried)


def _owner_session_environment(
    *, home: Path | None = None, discover: bool = True,
    require_sway: bool = False, require_wayland: bool = False,
    enter_owner: bool = False, prefer_direct_keys: Sequence[str] = (),
) -> tuple[dict[str, str], str]:
    account = _owner()
    selected_home = home or Path(account.pw_dir)
    runtime = _runtime_dir(account)
    env = {
        "HOME": str(selected_home), "USER": OWNER_USER, "LOGNAME": OWNER_USER,
        "PATH": os.environ.get("PATH", os.defpath), "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(selected_home / ".config"),
        "XDG_CACHE_HOME": str(selected_home / ".cache"),
        "XDG_STATE_HOME": str(selected_home / ".local/state"),
    }
    if not discover and not (require_sway or require_wayland) and not enter_owner:
        return env, "not-required"

    proc_observation = _benchmark_call(
        "staff.session-env.proc",
        lambda: _proc_sway_environments_observed(account.pw_uid),
        success=lambda result: isinstance(result, tuple) and len(result) == 2 and result[1] is True,
    )
    proc_sources = proc_observation[0]
    if enter_owner:
        _benchmark_call("staff.owner-switch", _volume_owner_switch)

    direct_mode = bool(prefer_direct_keys) and not enter_owner
    runtime_values: dict[str, list[tuple[str, str]]] = {"SWAYSOCK": [], "WAYLAND_DISPLAY": []}
    if direct_mode:
        for key in runtime_values:
            for candidate in _runtime_socket_candidates(key, account, runtime):
                value = str(candidate) if key == "SWAYSOCK" else candidate.name
                runtime_values[key].append(("runtime-discovered", value))
        direct_ready = True
        for key in prefer_direct_keys:
            candidates: list[Path] = []
            for _pid, values in proc_sources:
                value = values.get(key)
                path = _socket_path(value, runtime) if value else None
                if path is not None and _is_live_owned_socket(path, account, runtime):
                    candidates.append(path)
            for _source, value in runtime_values.get(key, []):
                path = _socket_path(value, runtime)
                if path is not None:
                    candidates.append(path)
            if len(set(candidates)) != 1:
                direct_ready = False
                break
    else:
        direct_ready = False

    if not direct_ready:
        system_observation = _benchmark_call(
            "staff.session-env.systemctl",
            lambda: _systemctl_environment_observed(account, selected_home, runtime),
            success=lambda result: isinstance(result, tuple) and len(result) == 2 and result[1] is True,
        )
        system_values = system_observation[0]
    else:
        system_values = {}
    values_by_key: dict[str, list[tuple[str, str]]] = {key: [] for key in ("SWAYSOCK", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "PULSE_SERVER")}
    for pid, values in proc_sources:
        for key in values_by_key:
            if values.get(key):
                values_by_key[key].append((f"proc:{pid}", values[key]))
    if direct_mode and direct_ready:
        for key, values in runtime_values.items():
            values_by_key[key].extend(values)
    for key, value in system_values.items():
        if value:
            values_by_key[key].append(("systemctl-user", value))

    sources: dict[str, str] = {}
    for key in ("SWAYSOCK", "WAYLAND_DISPLAY"):
        valid: list[tuple[str, str]] = []
        for source, value in values_by_key[key]:
            path = _socket_path(value, runtime)
            if path is not None and _is_live_owned_socket(path, account, runtime):
                valid.append((source, value))
        unique = {(source, value) for source, value in valid}
        paths = (
            {_socket_path(value, runtime) for _source, value in unique}
            if direct_mode else {value for _source, value in unique}
        )
        if len(paths) == 1:
            source, value = next(iter(unique))
            env[key] = value
            sources[key] = source
        elif len(paths) > 1:
            required_key = (key == "SWAYSOCK" and require_sway) or (key == "WAYLAND_DISPLAY" and require_wayland)
            if required_key or not direct_mode:
                raise FaceError("owner-session-socket-ambiguous", socket=key)
        else:
            live = _runtime_socket_candidates(key, account, runtime)
            if len(live) == 1:
                env[key] = str(live[0]) if key == "SWAYSOCK" else live[0].name
                sources[key] = "runtime-unique"
            elif len(live) > 1:
                required_key = (key == "SWAYSOCK" and require_sway) or (key == "WAYLAND_DISPLAY" and require_wayland)
                if required_key or (not direct_mode and (require_sway or require_wayland)):
                    raise FaceError("owner-session-socket-ambiguous", socket=key)

    dbus_candidates = values_by_key["DBUS_SESSION_BUS_ADDRESS"]
    for source, value in dbus_candidates:
        match = re.fullmatch(r"unix:path=(.+)", value)
        if not match:
            continue
        path = _socket_path(match.group(1), runtime)
        if path is not None and _is_live_owned_socket(path, account, runtime):
            env["DBUS_SESSION_BUS_ADDRESS"] = value
            sources["DBUS_SESSION_BUS_ADDRESS"] = source
            break
    if "DBUS_SESSION_BUS_ADDRESS" not in env:
        bus = runtime / "bus"
        if _is_live_owned_socket(bus, account, runtime):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
            sources["DBUS_SESSION_BUS_ADDRESS"] = "runtime-owner-bus"

    for source, value in values_by_key["PULSE_SERVER"]:
        if value.startswith("unix:"):
            candidate_value = value[5:]
            path = _socket_path(candidate_value, runtime)
            if path is not None and _is_live_owned_socket(path, account, runtime):
                env["PULSE_SERVER"] = value
                sources["PULSE_SERVER"] = source
                break

    if require_sway and "SWAYSOCK" not in env:
        raise FaceError("owner-sway-socket-unavailable")
    if require_wayland and "WAYLAND_DISPLAY" not in env:
        raise FaceError("owner-wayland-socket-unavailable")
    source_text = ";".join(f"{key.lower()}:{sources.get(key, 'unavailable')}" for key in ("SWAYSOCK", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "PULSE_SERVER"))
    return env, source_text


def owner_session_environment(
    *, home: Path | None = None, discover: bool = True,
    require_sway: bool = False, require_wayland: bool = False,
    enter_owner: bool = False, prefer_direct_keys: Sequence[str] = (),
) -> tuple[dict[str, str], str]:
    return _benchmark_call(
        "staff.session-env",
        lambda: _owner_session_environment(
            home=home, discover=discover,
            require_sway=require_sway, require_wayland=require_wayland,
            enter_owner=enter_owner, prefer_direct_keys=prefer_direct_keys,
        ),
    )


def owner_session_command(argv: Sequence[str], environment: Mapping[str, str]) -> tuple[list[str], dict[str, str]]:
    if not argv or not all(isinstance(item, str) and "\x00" not in item for item in argv):
        raise FaceError("owner-command-argv-invalid")
    return _runuser_command(argv, environment)


def _owner_run(
    argv: Sequence[str], environment: Mapping[str, str], *, timeout: float = 8,
) -> subprocess.CompletedProcess[str]:
    command, outer = owner_session_command(argv, environment)
    try:
        return nidus_run(command, timeout=timeout, env=outer)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(command, 127, "", type(error).__name__)


def owner_run(
    argv: Sequence[str], environment: Mapping[str, str], *, timeout: float = 8,
) -> subprocess.CompletedProcess[str]:
    return _benchmark_call(
        "staff.act",
        lambda: _owner_run(argv, environment, timeout=timeout),
        success=lambda result: isinstance(result, subprocess.CompletedProcess) and result.returncode == 0,
    )


def _owner_systemctl(*args: str, environment: Mapping[str, str], timeout: float) -> subprocess.CompletedProcess[str]:
    return systemctl("--user", *args, runner=lambda argv: owner_run(argv, environment, timeout=timeout))


def _root_process_run(
    argv: Sequence[str], environment: Mapping[str, str], *, action: str, timeout: float = 5,
) -> subprocess.CompletedProcess[str]:
    def run() -> subprocess.CompletedProcess[str]:
        try:
            return nidus_run(list(argv), timeout=timeout, env=environment)
        except (OSError, subprocess.SubprocessError) as error:
            return subprocess.CompletedProcess(list(argv), 127, "", type(error).__name__)

    accepted = (0, 1) if action == "pgrep" else (0,)
    return _benchmark_call(
        f"staff.act root {action}", run,
        success=lambda result: isinstance(result, subprocess.CompletedProcess) and result.returncode in accepted,
    )


def owner_spawn(
    argv: Sequence[str], environment: Mapping[str, str], *, scope: str | None = None,
) -> tuple[subprocess.Popen, int | None]:
    # Birth the whole app tree inside the owner's user manager, never in the staff unit's cgroup:
    # a staff restart kills its cgroup, and Chromium's zygotes and GPU process died with it.
    scoped = ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--slice=app.slice"]
    if scope is not None:
        scoped.append(f"--unit={scope}")
    command, outer = owner_session_command([*scoped, "--", *argv], environment)
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, env=outer,
        )
    except OSError:
        raise FaceError("owner-launch-exec-failed")
    time.sleep(0.05)
    exit_code = process.poll()
    if exit_code not in (None, 0):
        raise FaceError("owner-launch-exec-failed", exit=exit_code)
    return process, exit_code


def _require_string(payload: Mapping[str, Any], key: str, signal: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise FaceError(signal)
    return value


def _owner_utility(name: str) -> str | None:
    return shutil.which(name, path=os.environ.get("PATH", os.defpath))


def _sway_ipc_read_exact(connection: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise FaceError("swaymsg-query-failed")
        data.extend(chunk)
    return bytes(data)


def _sway_ipc_exchange(query_type: int, body: bytes, environment: Mapping[str, str]) -> bytes:
    socket_path = environment.get("SWAYSOCK")
    if not socket_path or "\x00" in socket_path or len(body) > _SWAY_IPC_MAX_REPLY_BYTES:
        raise FaceError("swaymsg-query-failed")
    try:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(_SWAY_IPC_TIMEOUT_SECONDS)
            connection.connect(socket_path)
            header = _SWAY_IPC_MAGIC + struct.pack("=II", len(body), query_type)
            connection.sendall(header + body)
            reply_header = _sway_ipc_read_exact(connection, _SWAY_IPC_HEADER_SIZE)
            if reply_header[:6] != _SWAY_IPC_MAGIC:
                raise FaceError("swaymsg-query-failed")
            reply_length, reply_type = struct.unpack("=II", reply_header[6:])
            if reply_type != query_type or reply_length > _SWAY_IPC_MAX_REPLY_BYTES:
                raise FaceError("swaymsg-query-failed")
            return _sway_ipc_read_exact(connection, reply_length)
        finally:
            connection.close()
    except FaceError:
        raise
    except (OSError, struct.error, ValueError):
        raise FaceError("swaymsg-query-failed")


def _sway_json(query: str, environment: Mapping[str, str]) -> Any:
    query_types = {"get_workspaces": 1, "get_outputs": 3, "get_tree": 4}
    query_type = query_types.get(query)
    if query_type is None:
        raise FaceError("swaymsg-query-failed")

    def exchange_and_parse() -> Any:
        response = _sway_ipc_exchange(query_type, b"", environment)
        try:
            return json.loads(response)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise FaceError("swaymsg-json-invalid")

    return _benchmark_call(f"staff.act ipc {query}", exchange_and_parse)


def _sway_command(
    command: str, environment: Mapping[str, str], *, raw: bool = False,
) -> subprocess.CompletedProcess[str]:
    argv = ["swaymsg", *(["-r"] if raw else []), command]

    def exchange() -> tuple[subprocess.CompletedProcess[str], bool]:
        try:
            response = _sway_ipc_exchange(0, command.encode("utf-8"), environment)
        except FaceError as error:
            return subprocess.CompletedProcess(argv, 127, "", str(error)), False
        output = response.decode("utf-8", errors="replace")
        returncode = 0
        parsed = True
        try:
            replies = json.loads(response)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            replies = None
            parsed = False
            returncode = 1
        if isinstance(replies, list) and any(
            isinstance(row, dict) and row.get("success") is False for row in replies
        ):
            returncode = 2
        completed = subprocess.CompletedProcess(argv, returncode, output, "")
        return completed, parsed and returncode == 0

    result = _benchmark_call(
        "staff.act ipc command", exchange,
        success=lambda value: isinstance(value, tuple) and len(value) == 2 and value[1] is True,
    )
    return result[0]


def focus(payload: dict[str, Any]) -> Mapping[str, Any]:
    direction = _require_string(payload, "direction", "face-focus-direction-required")
    if direction not in {"next", "prev"}:
        raise FaceError("face-focus-direction-invalid")
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    tree = _sway_json("get_tree", environment)
    workspaces = _sway_json("get_workspaces", environment)
    outputs = _sway_json("get_outputs", environment)
    if not isinstance(workspaces, list) or not isinstance(outputs, list) or not isinstance(tree, dict):
        raise FaceError("swaymsg-response-shape-invalid")
    workspace_by_name = {row.get("name"): row for row in workspaces if isinstance(row, dict) and isinstance(row.get("name"), str)}
    active_outputs = {row.get("name") for row in outputs if isinstance(row, dict) and row.get("active") is True and isinstance(row.get("name"), str)}
    windows: list[dict[str, Any]] = []

    def walk(node: dict[str, Any], workspace: str | None = None, output: str | None = None) -> None:
        kind = node.get("type")
        if kind == "output":
            output = node.get("name") if isinstance(node.get("name"), str) else None
        elif kind == "workspace":
            workspace = node.get("name") if isinstance(node.get("name"), str) else None
        children = list(node.get("nodes") or []) + list(node.get("floating_nodes") or [])
        if kind == "con" and not children:
            props = node.get("window_properties") or {}
            app_id = node.get("app_id") or ""
            window_class = props.get("class") or ""
            row = workspace_by_name.get(workspace)
            scratch = node.get("scratchpad_state") not in (None, "", "none")
            is_client = bool(app_id or window_class or node.get("window") is not None)
            hidden_here = bool(row and row.get("visible") is True and node.get("visible") is False)
            con_id = node.get("id")
            if row and output in active_outputs and is_client and not scratch and not hidden_here and type(con_id) is int:
                number = row.get("num", -1)
                if type(number) is not int or number < 0:
                    number = 2**31 - 1
                rect = node.get("rect") or {}
                y, x = rect.get("y", 0), rect.get("x", 0)
                windows.append({
                    "id": con_id, "workspace": workspace, "workspace_num": number,
                    "output": output, "y": y if type(y) is int else 0,
                    "x": x if type(x) is int else 0, "focused": node.get("focused") is True,
                })
        for child in children:
            if isinstance(child, dict):
                walk(child, workspace, output)

    walk(tree)
    windows.sort(key=lambda row: (row["workspace_num"], row["workspace"], row["output"], row["y"], row["x"], row["id"]))
    if not windows:
        return {
            "ok": True, "firstMissingSignal": "none", "changed": False,
            "target": None, "socket_source": socket_source,
        }
    active_index = next((i for i, row in enumerate(windows) if row["focused"]), -1)
    if direction == "next":
        index = (active_index + 1) % len(windows)
    else:
        index = (active_index - 1) % len(windows) if active_index >= 0 else len(windows) - 1
    target = windows[index]
    actions = (
        f"focus output {json.dumps(target['output'])}",
        f"workspace {json.dumps(target['workspace'])}",
        f'[con_id="{target["id"]}"] focus',
    )
    for action in actions:
        result = _sway_command(action, environment)
        if result.returncode != 0:
            raise FaceError(
                "swaymsg-focus-failed", target=target,
                socket_source=socket_source,
            )
    return {
        "ok": True, "firstMissingSignal": "none", "changed": True,
        "target": target, "socket_source": socket_source,
    }


def workspace(payload: dict[str, Any]) -> Mapping[str, Any]:
    direction = _require_string(payload, "direction", "face-workspace-direction-required")
    if direction not in {"prev", "next"}:
        raise FaceError("face-workspace-direction-invalid")
    carry = payload.get("carry")
    if carry is None:
        carry = False
    elif type(carry) is not bool:
        raise FaceError("face-workspace-carry-invalid")
    ring = payload.get("ring")
    if ring is None:
        ring = []
    elif not isinstance(ring, list) or any(type(number) is not int for number in ring):
        raise FaceError("face-workspace-ring-invalid")
    ring = sorted(set(ring))
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    workspaces = _sway_json("get_workspaces", environment)
    if not isinstance(workspaces, list):
        raise FaceError("face-workspace-workspaces-shape-invalid")
    focused = next((row for row in workspaces if isinstance(row, dict) and row.get("focused") is True), None)
    if focused is None:
        raise FaceError("face-workspace-focused-missing")
    previous = focused.get("num")
    if type(previous) is not int:
        raise FaceError("face-workspace-focused-num-invalid")
    ring = sorted(set(ring).union(
        row["num"] for row in workspaces
        if isinstance(row, dict) and type(row.get("num")) is int and row["num"] > 0
    ))
    if not ring:
        raise FaceError(
            "face-workspace-ring-empty", previous=previous, ring=ring,
            carry=carry, socket_source=socket_source,
        )
    try:
        index = ring.index(previous) if previous != -1 else 0
    except ValueError:
        index = 0
    offset = 1 if direction == "next" else -1
    target = ring[(index + offset) % len(ring)]
    commands = (
        [f"move container to workspace number {target}, workspace number {target}"]
        if carry else [f"workspace number {target}"]
    )
    refusal_context = {
        "target": target, "previous": previous, "ring": ring,
        "carry": carry, "socket_source": socket_source,
    }
    for command in commands:
        result = _sway_command(command, environment, raw=True)
        if result.returncode != 0:
            signal = "swaymsg-workspace-move-failed" if carry else "swaymsg-workspace-focus-failed"
            raise FaceError(signal, **refusal_context)
        try:
            response = json.loads(result.stdout)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
        if not isinstance(response, list) or not response or any(not isinstance(row, dict) for row in response):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
        if any(row.get("success") is False or row.get("parse_error") is True for row in response):
            raise FaceError("swaymsg-workspace-command-refused", **refusal_context)
        if any(row.get("success") is not True for row in response):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
    return {
        "ok": True, "firstMissingSignal": "none", "target": target,
        "previous": previous, "ring": ring, "carry": carry,
        "socket_source": socket_source,
    }


def fetch(payload: dict[str, Any]) -> Mapping[str, Any]:
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    workspaces = _sway_json("get_workspaces", environment)
    if not isinstance(workspaces, list):
        raise FaceError("swaymsg-workspaces-shape-invalid")
    current = next((row for row in workspaces if isinstance(row, dict) and row.get("focused") is True), None)
    if current is None or not isinstance(current.get("name"), str):
        raise FaceError("sway-focused-workspace-missing")
    current_name = current["name"]
    workspace_names = {row.get("name") for row in workspaces if isinstance(row, dict) and isinstance(row.get("name"), str)}
    tree = _sway_json("get_tree", environment)
    if not isinstance(tree, dict):
        raise FaceError("swaymsg-tree-shape-invalid")
    windows: list[int] = []

    def walk(node: dict[str, Any], workspace: str | None = None) -> None:
        if node.get("type") == "workspace":
            workspace = node.get("name") if isinstance(node.get("name"), str) else None
        children = list(node.get("nodes") or []) + list(node.get("floating_nodes") or [])
        if node.get("type") == "con" and not children:
            props = node.get("window_properties") or {}
            app_id = node.get("app_id") or ""
            window_class = props.get("class") or ""
            scratch = node.get("scratchpad_state") not in (None, "", "none")
            is_client = bool(app_id or window_class or node.get("window") is not None)
            con_id = node.get("id")
            if workspace in workspace_names and workspace != current_name and is_client and not scratch and type(con_id) is int:
                windows.append(con_id)
        for child in children:
            if isinstance(child, dict):
                walk(child, workspace)

    walk(tree)
    moved: list[int] = []
    failure: str | None = None
    try:
        for con_id in windows:
            selector = f'[con_id="{con_id}"] move container to workspace {json.dumps(current_name)}'
            result = _sway_command(selector, environment)
            if result.returncode != 0:
                failure = "swaymsg-move-failed"
                break
            moved.append(con_id)
    finally:
        refocus = _sway_command(f"workspace {json.dumps(current_name)}", environment)
    if failure:
        raise FaceError(
            failure, moved_count=len(moved), requested_count=len(windows),
            refocus_ok=refocus.returncode == 0, socket_source=socket_source,
        )
    if refocus.returncode != 0:
        raise FaceError(
            "swaymsg-refocus-failed", moved_count=len(moved),
            requested_count=len(windows), socket_source=socket_source,
        )
    return {
        "ok": True, "firstMissingSignal": "none", "moved_count": len(moved),
        "requested_count": len(windows), "current_workspace": current_name,
        "socket_source": socket_source,
    }


def launch(payload: dict[str, Any]) -> Mapping[str, Any]:
    desktop_id = payload.get("desktop_id")
    menu = payload.get("menu")
    if desktop_id is not None:
        if menu is not None or not isinstance(desktop_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.desktop", desktop_id):
            raise FaceError("face-launch-desktop-id-invalid")
        home = Path(DEFAULT_OWNER_HOME)
        environment, socket_source = owner_session_environment(
            home=home, discover=True, require_wayland=True,
            prefer_direct_keys=("WAYLAND_DISPLAY",),
        )
        gtk_launch = _owner_utility("gtk-launch")
        if gtk_launch:
            argv = [gtk_launch, desktop_id[:-8] if desktop_id.endswith(".desktop") else desktop_id]
            launcher = "gtk-launch"
        else:
            gio = _owner_utility("gio")
            if not gio:
                raise FaceError("face-launch-utility-missing")
            candidates = [
                home / ".local/share/applications",
                Path("/usr/local/share/applications"),
                Path("/usr/share/applications"),
            ]
            app_path = None
            for directory in candidates:
                try:
                    candidate = directory / desktop_id
                    if candidate.is_file() and not candidate.is_symlink():
                        app_path = candidate
                        break
                except OSError:
                    continue
            if app_path is None:
                raise FaceError("face-launch-desktop-id-not-found")
            argv = [gio, "launch", str(app_path)]
            launcher = "gio"
    else:
        if menu not in (None, True):
            raise FaceError("face-launch-menu-invalid")
        home = Path(DEFAULT_OWNER_HOME)
        environment, socket_source = owner_session_environment(
            home=home, discover=True, require_wayland=True,
            prefer_direct_keys=("WAYLAND_DISPLAY",),
        )
        support = str(Path(__file__).with_name("launch_menu.py"))
        pin_result = owner_run(["/usr/bin/python3", support, "pin", str(home)], environment)
        if pin_result.returncode != 0:
            raise FaceError("face-launch-pin-cache-failed")
        try:
            pinned = int(pin_result.stdout.strip())
        except ValueError:
            raise FaceError("face-launch-pin-cache-invalid")
        argv = [
            "wofi", "--show", "drun", "--normal-window", "--conf", str(home / ".config/wofi/config"),
            "--style", str(home / ".config/wofi/style.css"),
            "--cache-file", str(home / ".local/state/hometv-launcher/wofi-drun-cache"),
            "--sort-order", "default", "--allow-images", "--parse-search", "--no-custom-entry",
        ]
        launcher = "wofi"
    carried = _carry_presentation_environment(environment)
    process, exit_code = owner_spawn(argv, environment)
    result = {
        "ok": True, "firstMissingSignal": "none", "launched": True,
        "detached": True, "launcher": launcher, "pid": process.pid,
        "early_exit": exit_code, "socket_source": socket_source,
        "presentation_keys": carried,
    }
    if launcher == "wofi":
        account = _owner()
        # When root calls runuser, Popen's PID is the runuser supervisor, not
        # the owner process that Sway identifies. Resolve its direct child.
        wofi_pid = process.pid
        if os.geteuid() != account.pw_uid:
            wofi_pid = None
            for _ in range(10):
                try:
                    children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
                    if len(children) == 1:
                        wofi_pid = int(children[0])
                        break
                except (OSError, ValueError):
                    break
                time.sleep(0.01)
        watcher_started = False
        if wofi_pid is not None and exit_code is None:
            try:
                owner_spawn(["/usr/bin/python3", support, "watch", str(wofi_pid)], environment)
                watcher_started = True
            except FaceError:
                pass
        result.update(pinned=pinned, watcher_started=watcher_started)
    return result


_SCREENSHOT_CAPTURE_NAME = "agathodaimon-face-screenshot.png"
_SCREENSHOT_CREATE_CAPTURE = """
import os, stat, sys
path = sys.argv[1]
fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_nlink != 1:
        raise SystemExit(74)
    os.fchmod(fd, 0o600)
finally:
    os.close(fd)
"""
_SCREENSHOT_TRUNCATE_CAPTURE = """
import os, stat, sys
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_nlink != 1:
        raise SystemExit(74)
    os.fchmod(fd, 0o600)
    os.ftruncate(fd, 0)
finally:
    os.close(fd)
"""
_SCREENSHOT_SATTY_WAITER = r'''
import os, stat, subprocess, sys
satty, capture, uid, lock_fd = sys.argv[1:]
uid = int(uid)
lock_fd = int(lock_fd)
metadata = os.fstat(lock_fd)
if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != uid:
    raise SystemExit(70)
result = subprocess.run(
    [satty, "-f", capture], stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    close_fds=True, check=False,
)
raise SystemExit(result.returncode)
'''
_SCREENSHOT_SWAPPY_WAITER = r'''
import os, pathlib, stat, subprocess, sys
capture, swappy, pictures_home, wl_paste, notify_send, uid, lock_fd = sys.argv[1:]
uid = int(uid)
lock_fd = int(lock_fd)
metadata = os.fstat(lock_fd)
if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != uid:
    raise SystemExit(70)
original = sys.stdin.buffer.read()
home = pathlib.Path(pictures_home)
screenshots = home / "Pictures" / "Screenshots"

def files_now():
    for directory in (home, home / "Pictures", screenshots):
        try:
            item = os.lstat(directory)
        except FileNotFoundError:
            return {}
        except OSError:
            return None
        if stat.S_ISLNK(item.st_mode) or not stat.S_ISDIR(item.st_mode) or item.st_uid != uid:
            return None
    result = {}
    try:
        with os.scandir(screenshots) as entries:
            for entry in entries:
                try:
                    item = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(item.st_mode) and item.st_uid == uid:
                    result[entry.name] = item.st_mtime_ns
    except OSError:
        return None
    return result

before = files_now()
try:
    editor = subprocess.Popen(
        [swappy, "-f", capture], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
except OSError:
    raise SystemExit(71)
editor.wait()
after = files_now()
saved = None
if before is not None and after is not None:
    added = [name for name in after if name not in before]
    if added:
        saved = max(added, key=lambda name: after[name])

def clipboard_changed():
    if not wl_paste:
        return False
    try:
        reader = subprocess.Popen(
            [wl_paste, "--type", "image/png"], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        )
    except OSError:
        return False
    offset = 0
    changed = False
    try:
        while True:
            chunk = reader.stdout.read(65536)
            if not chunk:
                break
            if offset + len(chunk) > len(original) or original[offset:offset + len(chunk)] != chunk:
                changed = True
            offset += len(chunk)
        return reader.wait(timeout=8) == 0 and (changed or offset != len(original))
    except (OSError, subprocess.SubprocessError):
        try:
            reader.kill()
        except OSError:
            pass
        return False

def notify(message):
    if not notify_send or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return
    try:
        subprocess.run(
            [notify_send, message],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass

if saved is not None:
    safe_name = "".join(character for character in saved if character.isprintable())[:180]
    notify("Saved " + safe_name)
elif clipboard_changed():
    notify("Copied to clipboard")
'''


def _screenshot_process_environments(account: pwd.struct_passwd) -> list[tuple[str, str, dict[str, str]]]:
    found: list[tuple[str, str, dict[str, str]]] = []
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != account.pw_uid:
                continue
            comm = (entry / "comm").read_text(encoding="utf-8").strip().lower()
            command = (entry / "cmdline").read_bytes().split(b"\x00", 1)[0].decode("utf-8", "replace")
            name = Path(command).name.lower()
            compositor = "sway" if comm == "sway" or name == "sway" else (
                "hyprland" if comm == "hyprland" or name == "hyprland" else None
            )
            if compositor is None:
                continue
            raw = (entry / "environ").read_bytes()
        except OSError:
            continue
        values: dict[str, str] = {}
        for item in raw.split(b"\x00"):
            key, separator, value = item.partition(b"=")
            if not separator:
                continue
            try:
                values[key.decode("ascii")] = value.decode("utf-8")
            except UnicodeError:
                continue
        found.append((entry.name, compositor, values))
    return found


def _screenshot_systemd_environment(
    account: pwd.struct_passwd, runtime: Path,
) -> dict[str, str]:
    environment = {
        "HOME": account.pw_dir, "USER": OWNER_USER, "LOGNAME": OWNER_USER,
        "PATH": os.environ.get("PATH", os.defpath), "XDG_RUNTIME_DIR": str(runtime),
    }
    bus = runtime / "bus"
    if _is_live_owned_socket(bus, account, runtime):
        environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    result = _owner_systemctl("show-environment", environment=environment, timeout=3)
    if result.returncode != 0:
        return {}
    values: dict[str, str] = {}
    allowed = {
        "PATH", "SWAYSOCK", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE",
        "DBUS_SESSION_BUS_ADDRESS",
    }
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in allowed:
            values[key] = value
    return values


def _screenshot_safe_runtime(account: pwd.struct_passwd) -> Path:
    runtime = _runtime_dir(account)
    try:
        metadata = os.lstat(runtime)
    except OSError:
        raise FaceError("face-screenshot-runtime-directory-unavailable")
    if (
        stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != account.pw_uid or metadata.st_mode & 0o077
    ):
        raise FaceError("face-screenshot-runtime-directory-unsafe")
    return runtime


def _screenshot_unique_value(
    observations: Sequence[tuple[str, str]], key: str, *, source: str,
) -> tuple[str, str] | None:
    unique: dict[str, str] = {}
    for origin, value in observations:
        if value and "\x00" not in value:
            unique.setdefault(value, origin)
    if len(unique) > 1:
        raise FaceError(f"face-screenshot-{key.lower().replace('_', '-')}-ambiguous")
    if not unique:
        return None
    value, origin = next(iter(unique.items()))
    return value, origin if origin else source


def _screenshot_runtime_socket(
    value: str, key: str, account: pwd.struct_passwd, runtime: Path,
) -> Path | None:
    path = _socket_path(value, runtime)
    if path is None or not _is_live_owned_socket(path, account, runtime):
        return None
    return path


def _screenshot_external_socket(path: str, account: pwd.struct_passwd, runtime: Path) -> bool:
    candidate = Path(path)
    if not candidate.is_absolute() or "\x00" in path or any(part in {".", ".."} for part in candidate.parts):
        return False
    try:
        parts = candidate.parts
        current = Path(parts[0])
        for part in parts[1:-1]:
            current = current / part
            metadata = os.lstat(current)
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                return False
            if current == runtime or runtime in current.parents:
                if metadata.st_uid != account.pw_uid:
                    return False
            if metadata.st_mode & 0o002 and not metadata.st_mode & stat.S_ISVTX:
                return False
        metadata = os.lstat(candidate)
        if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != account.pw_uid:
            return False
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.25)
        try:
            probe.connect(str(candidate))
        finally:
            probe.close()
        return True
    except (OSError, ValueError):
        return False


def _screenshot_bus_path(value: str) -> str | None:
    first = value.split(";", 1)[0].split(",", 1)[0]
    if not first.startswith("unix:path="):
        return None
    path = first[len("unix:path="):]
    return path if path and Path(path).is_absolute() else None


def _screenshot_owner_environment(
    *, window: bool,
) -> tuple[dict[str, str], str, pwd.struct_passwd, Path]:
    account = _owner()
    runtime = _screenshot_safe_runtime(account)
    process_environments = _screenshot_process_environments(account)
    systemd_environment = _screenshot_systemd_environment(account, runtime)

    wayland_observations = [
        (f"proc:{pid}", values["WAYLAND_DISPLAY"])
        for pid, _compositor, values in process_environments
        if values.get("WAYLAND_DISPLAY")
        and _screenshot_runtime_socket(values["WAYLAND_DISPLAY"], "WAYLAND_DISPLAY", account, runtime)
    ]
    wayland = _screenshot_unique_value(wayland_observations, "WAYLAND_DISPLAY", source="proc")
    if wayland is None:
        value = systemd_environment.get("WAYLAND_DISPLAY", "")
        if value and _screenshot_runtime_socket(value, "WAYLAND_DISPLAY", account, runtime):
            wayland = (value, "systemd-user")
    if wayland is None:
        candidates = _runtime_socket_candidates("WAYLAND_DISPLAY", account, runtime)
        if len(candidates) > 1:
            raise FaceError("face-screenshot-wayland-display-ambiguous")
        if candidates:
            wayland = (candidates[0].name, "runtime-unique")
    if wayland is None:
        raise FaceError("face-screenshot-wayland-display-unavailable")

    session_records = [
        record for record in process_environments
        if record[2].get("WAYLAND_DISPLAY") == wayland[0]
    ]
    path_observations = [
        (f"proc:{pid}", values["PATH"])
        for pid, _compositor, values in session_records if values.get("PATH")
    ]
    owner_path_value = None
    if any(record[1] == "sway" for record in session_records):
        owner_path_value = _screenshot_unique_value(path_observations, "OWNER_PATH", source="proc")
    if owner_path_value is None and systemd_environment.get("PATH"):
        owner_path_value = (systemd_environment["PATH"], "systemd-user")
    if owner_path_value is None:
        owner_path_value = _screenshot_unique_value(path_observations, "OWNER_PATH", source="proc")
    if owner_path_value is None:
        raise FaceError("face-screenshot-owner-path-unavailable")
    owner_path, path_source = owner_path_value
    path_entries = owner_path.split(os.pathsep)
    if not owner_path or any(not entry or not Path(entry).is_absolute() for entry in path_entries):
        raise FaceError("face-screenshot-owner-path-invalid")

    environment = {
        "HOME": account.pw_dir, "USER": OWNER_USER, "LOGNAME": OWNER_USER,
        "PATH": owner_path, "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(Path(account.pw_dir) / ".config"),
        "XDG_CACHE_HOME": str(Path(account.pw_dir) / ".cache"),
        "XDG_STATE_HOME": str(Path(account.pw_dir) / ".local/state"),
        "WAYLAND_DISPLAY": wayland[0],
    }
    source_parts = [f"wayland:{wayland[1]}", f"path:{path_source}"]

    compositor_records = [record for record in session_records if record[1] in {"sway", "hyprland"}]
    bus_observations: list[tuple[str, str]] = []
    for pid, _compositor, values in compositor_records:
        address = values.get("DBUS_SESSION_BUS_ADDRESS", "")
        path = _screenshot_bus_path(address) if address else None
        if path and _screenshot_external_socket(path, account, runtime):
            bus_observations.append((f"proc:{pid}", address))
    bus = _screenshot_unique_value(bus_observations, "DBUS_SESSION_BUS_ADDRESS", source="proc")
    if bus is None:
        address = systemd_environment.get("DBUS_SESSION_BUS_ADDRESS", "")
        path = _screenshot_bus_path(address) if address else None
        if path and _screenshot_external_socket(path, account, runtime):
            bus = (address, "systemd-user")
    if bus is not None:
        environment["DBUS_SESSION_BUS_ADDRESS"] = bus[0]
        source_parts.append(f"dbus:{bus[1]}")

    if window:
        sway_observations = [
            (f"proc:{pid}", values["SWAYSOCK"])
            for pid, compositor, values in process_environments
            if compositor == "sway" and values.get("SWAYSOCK")
            and _screenshot_runtime_socket(values["SWAYSOCK"], "SWAYSOCK", account, runtime)
        ]
        sway = _screenshot_unique_value(sway_observations, "SWAYSOCK", source="proc")
        if sway is None:
            value = systemd_environment.get("SWAYSOCK", "")
            if value and _screenshot_runtime_socket(value, "SWAYSOCK", account, runtime):
                sway = (value, "systemd-user")
        if sway is None:
            candidates = _runtime_socket_candidates("SWAYSOCK", account, runtime)
            if len(candidates) > 1:
                raise FaceError("face-screenshot-sway-socket-ambiguous")
            if candidates:
                sway = (str(candidates[0]), "runtime-unique")
        if sway is not None:
            path = _screenshot_runtime_socket(sway[0], "SWAYSOCK", account, runtime)
            environment["SWAYSOCK"] = str(path) if path is not None else sway[0]
            source_parts.append(f"sway:{sway[1]}")

        hypr_processes = [record for record in process_environments if record[1] == "hyprland"]
        hypr_observations = [
            (f"proc:{pid}", values["HYPRLAND_INSTANCE_SIGNATURE"])
            for pid, _compositor, values in hypr_processes
            if values.get("HYPRLAND_INSTANCE_SIGNATURE")
        ]
        hypr = _screenshot_unique_value(hypr_observations, "HYPRLAND_INSTANCE_SIGNATURE", source="proc")
        manager_signature = systemd_environment.get("HYPRLAND_INSTANCE_SIGNATURE")
        if hypr is not None and manager_signature and manager_signature != hypr[0]:
            raise FaceError("face-screenshot-hyprland-instance-signature-ambiguous")
        if hypr is None and systemd_environment.get("HYPRLAND_INSTANCE_SIGNATURE"):
            hypr = (systemd_environment["HYPRLAND_INSTANCE_SIGNATURE"], "systemd-user")
        if hypr is not None:
            signature, signature_source = hypr
            if (
                len(signature) > 256 or signature in {".", ".."}
                or "/" in signature or "\\" in signature or "\x00" in signature
            ):
                raise FaceError("face-screenshot-hyprland-signature-invalid")
            hypr_root = runtime / "hypr"
            hypr_directory = hypr_root / signature
            try:
                root_metadata = os.lstat(hypr_root)
                directory_metadata = os.lstat(hypr_directory)
            except OSError:
                raise FaceError("face-screenshot-hyprland-signature-unavailable")
            if (
                stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode)
                or root_metadata.st_uid != account.pw_uid
                or stat.S_ISLNK(directory_metadata.st_mode) or not stat.S_ISDIR(directory_metadata.st_mode)
                or directory_metadata.st_uid != account.pw_uid
            ):
                raise FaceError("face-screenshot-hyprland-signature-unsafe")
            control_socket = hypr_directory / ".socket.sock"
            if not _is_live_owned_socket(control_socket, account, runtime):
                raise FaceError("face-screenshot-hyprland-signature-unavailable")
            environment["HYPRLAND_INSTANCE_SIGNATURE"] = signature
            source_parts.append(f"hyprland:{signature_source}")
        elif hypr_processes:
            raise FaceError("face-screenshot-hyprland-signature-unavailable")
        if sway is None and hypr is None:
            raise FaceError("face-screenshot-window-compositor-unavailable")
        if sway is not None and hypr is not None:
            raise FaceError("face-screenshot-window-compositor-ambiguous")

    return environment, ";".join(source_parts), account, runtime


def _screenshot_utility(name: str, owner_path: str) -> str | None:
    utility = shutil.which(name, path=owner_path)
    if utility is None:
        return None
    try:
        metadata = os.stat(utility)
    except OSError:
        return None
    return utility if stat.S_ISREG(metadata.st_mode) and os.access(utility, os.X_OK) else None


def _screenshot_satty_starts(satty: str, environment: Mapping[str, str]) -> bool:
    # --version exercises the loader without opening an editor or reading a capture.
    command, outer = owner_session_command([satty, "--version"], environment)
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, env=outer, text=True,
        )
    except OSError:
        return False
    try:
        return process.wait(timeout=1) == 0
    except subprocess.TimeoutExpired:
        _screenshot_stop_process_group(process)
        return False


def _screenshot_prepare_capture(
    path: Path, environment: Mapping[str, str], python: str,
) -> int:
    prepared = owner_run([python, "-c", _SCREENSHOT_CREATE_CAPTURE, str(path)], environment)
    if prepared.returncode != 0:
        raise FaceError("face-screenshot-capture-file-create-failed")
    try:
        fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise FaceError("face-screenshot-capture-file-open-failed")
    try:
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != _owner().pw_uid
            or metadata.st_nlink != 1 or metadata.st_mode & 0o077
        ):
            raise FaceError("face-screenshot-capture-file-unsafe")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise FaceError("face-screenshot-capture-busy")
        reset = owner_run([python, "-c", _SCREENSHOT_TRUNCATE_CAPTURE, str(path)], environment)
        if reset.returncode != 0:
            raise FaceError("face-screenshot-capture-reset-failed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _screenshot_capture_bytes(path: Path, fd: int, account: pwd.struct_passwd) -> bytes:
    try:
        path_metadata = os.lstat(path)
        metadata = os.fstat(fd)
        if (
            stat.S_ISLNK(path_metadata.st_mode) or not stat.S_ISREG(path_metadata.st_mode)
            or path_metadata.st_uid != account.pw_uid or metadata.st_ino != path_metadata.st_ino
            or not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != account.pw_uid
            or metadata.st_nlink != 1 or metadata.st_mode & 0o077 or metadata.st_size <= 0
        ):
            raise FaceError("face-screenshot-capture-file-unsafe")
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                raise FaceError("face-screenshot-capture-read-failed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except FaceError:
        raise
    except OSError:
        raise FaceError("face-screenshot-capture-read-failed")


def _screenshot_owner_run_bytes(
    argv: Sequence[str], environment: Mapping[str, str], payload: bytes,
) -> subprocess.CompletedProcess[bytes]:
    command, outer = owner_session_command(argv, environment)
    try:
        return subprocess.run(
            command, input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=12, check=False, env=outer,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return subprocess.CompletedProcess(command, 127, b"", type(error).__name__.encode())


def _screenshot_spawn_with_fd(
    argv: Sequence[str], environment: Mapping[str, str], capture_fd: int,
    *, input_bytes: bytes | None = None,
) -> tuple[subprocess.Popen, int | None]:
    command, outer = owner_session_command(argv, environment)
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, env=outer, pass_fds=(capture_fd,),
        )
    except OSError:
        raise FaceError("face-screenshot-editor-launch-failed")
    if input_bytes is not None:
        try:
            assert process.stdin is not None
            process.stdin.write(input_bytes)
            process.stdin.close()
        except (BrokenPipeError, OSError):
            try:
                process.terminate()
                process.wait(timeout=1)
            except (OSError, subprocess.SubprocessError):
                pass
            raise FaceError("face-screenshot-waiter-input-failed")
    time.sleep(0.05)
    exit_code = process.poll()
    if exit_code not in (None, 0):
        raise FaceError("face-screenshot-editor-launch-failed", exit=exit_code)
    return process, exit_code


def _screenshot_geometry_from_rect(rect: Any, signal: str) -> str:
    if not isinstance(rect, Mapping):
        raise FaceError(signal)
    x, y, width, height = (rect.get(key) for key in ("x", "y", "width", "height"))
    if (
        type(x) is not int or type(y) is not int or type(width) is not int or type(height) is not int
        or width <= 0 or height <= 0
    ):
        raise FaceError(signal)
    return f"{x},{y} {width}x{height}"


def _screenshot_sway_geometry(environment: Mapping[str, str]) -> str:
    tree = _sway_json("get_tree", environment)
    if not isinstance(tree, Mapping):
        raise FaceError("face-screenshot-sway-tree-invalid")
    focused: list[Mapping[str, Any]] = []

    def visit(node: Mapping[str, Any]) -> None:
        children = list(node.get("nodes") or []) + list(node.get("floating_nodes") or [])
        if node.get("focused") is True and node.get("type") == "con" and not children:
            focused.append(node)
        for child in children:
            if isinstance(child, Mapping):
                visit(child)

    visit(tree)
    if len(focused) != 1:
        raise FaceError("face-screenshot-sway-focused-window-ambiguous")
    return _screenshot_geometry_from_rect(focused[0].get("rect"), "face-screenshot-sway-focused-rect-invalid")


def _screenshot_hypr_geometry(environment: Mapping[str, str], hyprctl: str) -> str:
    result = owner_run([hyprctl, "activewindow", "-j"], environment)
    if result.returncode != 0:
        raise FaceError("face-screenshot-hyprland-activewindow-failed")
    try:
        active = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError, RecursionError):
        raise FaceError("face-screenshot-hyprland-activewindow-invalid")
    if not isinstance(active, Mapping):
        raise FaceError("face-screenshot-hyprland-activewindow-invalid")
    at, size = active.get("at"), active.get("size")
    if (
        not isinstance(at, list) or len(at) != 2 or not isinstance(size, list) or len(size) != 2
        or any(type(value) is not int for value in (*at, *size)) or size[0] <= 0 or size[1] <= 0
    ):
        raise FaceError("face-screenshot-hyprland-activewindow-rect-invalid")
    return f"{at[0]},{at[1]} {size[0]}x{size[1]}"


def _screenshot_stop_process_group(process: subprocess.Popen[str]) -> None:
    process_group = process.pid
    try:
        os.killpg(process_group, signal.SIGTERM)
    except OSError:
        pass

    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        try:
            os.killpg(process_group, 0)
        except ProcessLookupError:
            break
        except OSError:
            break
        remaining = deadline - time.monotonic()
        try:
            process.communicate(timeout=min(0.05, remaining))
        except subprocess.TimeoutExpired:
            pass
        except (OSError, subprocess.SubprocessError):
            break
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        group_exists = False
    except OSError:
        group_exists = True
    else:
        group_exists = True
    if group_exists:
        try:
            os.killpg(process_group, signal.SIGKILL)
        except OSError:
            pass

    try:
        process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process_group, signal.SIGKILL)
        except OSError:
            pass
        try:
            process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
    except (OSError, subprocess.SubprocessError):
        pass


def _screenshot_area_geometry(slurp: str, environment: Mapping[str, str]) -> str | None:
    command, outer = owner_session_command([slurp], environment)
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, start_new_session=True, env=outer,
        )
    except (OSError, subprocess.SubprocessError):
        raise FaceError("face-screenshot-slurp-failed", exit=127)
    try:
        stdout, stderr = process.communicate(timeout=100)
    except subprocess.TimeoutExpired:
        _screenshot_stop_process_group(process)
        raise FaceError("face-screenshot-slurp-timeout", timeout=100)
    except (OSError, subprocess.SubprocessError):
        _screenshot_stop_process_group(process)
        raise FaceError("face-screenshot-slurp-failed", exit=127)
    if process.returncode == 1 and stderr.strip() in ("", "selection cancelled"):
        return None
    if process.returncode != 0:
        raise FaceError("face-screenshot-slurp-failed", exit=process.returncode)
    match = re.fullmatch(r"\s*(-?\d+),(-?\d+)\s+(\d+)x(\d+)\s*", stdout)
    if match is None or int(match.group(3)) <= 0 or int(match.group(4)) <= 0:
        raise FaceError("face-screenshot-slurp-geometry-invalid")
    return f"{match.group(1)},{match.group(2)} {match.group(3)}x{match.group(4)}"


_DICTATE_PID = "agathodaimon-face-dictate.pid"
_DICTATE_WAV = "agathodaimon-face-dictate.wav"
_DICTATE_UPLOAD_SECONDS = 30
_DICTATE_STOP_SECONDS = 3


_DICTATE_ROSTER_DOOR = "/api/v1/ruyi"
_DICTATE_ROSTER_NOUN = "network/ruyi-staff-roster"
_DICTATE_ROSTER_VERB = "list-the-ruyi-staves-of-the-lan-with-their-trust-by-reading-the-store-and-sweeping-the-peers"
_DICTATE_ROSTER_SECONDS = 3
_DICTATE_ROSTER_LIMIT = 4 * 1024 * 1024
_DICTATE_PROMPT = "transcribe the speech with proper punctuation and capitalization."


def _dictate_roster_seat() -> str:
    """Mirror public harmonia registrant.rs:30-34,656-701,771-791;
    stage-profile/groups.rs:256-263 owns caduceus.seat_port, with no default.
    The existing scratch root redirects both config and the route observation.
    """
    config_path = appliance_runtime_path("config")
    root = config_path.parents[2]
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        port = config.get("caduceus", {}).get("seat_port")
    except (OSError, ValueError, AttributeError):
        port = None
    if type(port) is not int or not 0 < port < 65536:
        raise FaceError("ruyi-seat-undeclared")
    try:
        perspective = json.loads((config_path.parent / "ruyi.json").read_text(encoding="utf-8"))
        row = perspective.get("self", {})
        gateway_mac = perspective.get("gateway_seat", {}).get("mac")
        if isinstance(gateway_mac, str) and gateway_mac and row.get("mac") == gateway_mac:
            return f"http://127.0.0.1:{port}{_DICTATE_ROSTER_DOOR}"
    except (OSError, ValueError, AttributeError):
        row = {}
    try:
        routes = (root / "proc/net/route").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        raise FaceError("ruyi-default-gateway-unavailable")
    for line in routes.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":
            continue
        try:
            number = int(fields[2], 16)
            if number == 0:
                continue
            gateway = socket.inet_ntoa(number.to_bytes(4, "little"))
        except (ValueError, OverflowError):
            continue
        local = row.get("ipv4") == gateway if isinstance(row, dict) else False
        # Mirror gateway_is_local, including secondary IPv4 addresses.
        try:
            addresses = nidus_run(
                ["/usr/bin/ip", "-4", "-o", "addr", "show"], stdin=subprocess.DEVNULL,
                discard_stderr=True, timeout=2,
            )
            local = local or (addresses.returncode == 0 and any(
                word.split("/", 1)[0] == gateway for word in addresses.stdout.split()
            ))
        except (OSError, subprocess.TimeoutExpired):
            pass  # An unavailable local-address observation does not invent a local seat.
        host = "127.0.0.1" if local else gateway
        return f"http://{host}:{port}{_DICTATE_ROSTER_DOOR}"
    raise FaceError("ruyi-default-gateway-unavailable")


def _dictate_speech_server(environment: Mapping[str, str], tools: Mapping[str, str]) -> dict[str, Any]:
    try:
        seat = _dictate_roster_seat()
        curl = shutil.which("curl", path=environment["PATH"])
        if curl is None:
            raise FaceError("ruyi-roster-client-unavailable")
        def ask(url: str, named: bool) -> tuple[bytes, int]:
            argv = [curl, "--disable", "--silent", "--fail", "--noproxy", "*", "--max-time", str(_DICTATE_ROSTER_SECONDS),
                    "--max-filesize", str(_DICTATE_ROSTER_LIMIT)]
            if named:
                argv += ["--header", "Content-Type: application/json", "--data", "{}", "--write-out", "\n%{http_code}"]
            process = _dictate_spawn(argv + ["--url", url], environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            try:
                output, _ = process.communicate(timeout=_DICTATE_ROSTER_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise FaceError("ruyi-roster-timeout")
            if process.returncode and not (named and process.returncode == 22):
                signal_name = "ruyi-roster-timeout" if process.returncode == 28 else "ruyi-roster-unreachable"
                raise FaceError(signal_name)
            return output, process.returncode

        named_url = seat.removesuffix(_DICTATE_ROSTER_DOOR) + f"/api/v1/{_DICTATE_ROSTER_NOUN}/{_DICTATE_ROSTER_VERB}"
        output, code = ask(named_url, True)
        body, separator, status = output.rpartition(b"\n")
        try:
            roster = json.loads(body) if not code and separator and status == b"200" and len(body) <= _DICTATE_ROSTER_LIMIT else None
        except (ValueError, UnicodeError):
            roster = None
        stop = roster.get("stop") if isinstance(roster, dict) else None
        named_good = (isinstance(roster, dict) and roster.get("schema") == "caduceus.staff.receipt.v1"
                      and isinstance(stop, dict) and stop.get("noun") == _DICTATE_ROSTER_NOUN
                      and stop.get("verb") == _DICTATE_ROSTER_VERB and isinstance(roster.get("staves"), list))
        if not named_good:
            output, _ = ask(seat, False)
            try:
                roster = json.loads(output) if len(output) <= _DICTATE_ROSTER_LIMIT else None
            except (ValueError, UnicodeError):
                roster = None
            if not isinstance(roster, dict):
                raise FaceError("ruyi-roster-malformed")
            schema = roster.get("schema")
            if schema == "caduceus.staff.receipt.v1":
                stop = roster.get("stop")
                matches = (isinstance(stop, dict)
                           and stop.get("noun") == _DICTATE_ROSTER_DOOR.removeprefix("/api/v1/")
                           and stop.get("verb") == "")
            else:
                matches = schema == "caduceus.ruyi.v1"
            if not matches or not isinstance(roster.get("staves"), list):
                raise FaceError("ruyi-roster-malformed")
        if not isinstance(roster, dict) or ("ok" in roster and roster["ok"] is not True):
            raise FaceError("ruyi-roster-malformed")
        # Neither timestamps nor the stored perspective select a service.
        for stave in roster["staves"]:
            if not isinstance(stave, dict):
                raise FaceError("ruyi-roster-malformed")
            services = stave.get("services")
            if services is None:
                continue
            if not isinstance(services, list):
                raise FaceError("ruyi-roster-malformed")
            for service in services:
                if not isinstance(service, dict):
                    raise FaceError("ruyi-roster-malformed")
                if (service.get("kind") != "speech-to-text"
                        or service.get("protocol") != "openai-audio-transcriptions"):
                    continue
                host = stave.get("canonical_name") or stave.get("ipv4")
                port, path, model = service.get("port"), service.get("path"), service.get("model")
                if (not isinstance(host, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host) is None
                        or type(port) is not int or not 0 < port < 65536
                        or not isinstance(path, str) or re.fullmatch(r"/[^\s\x00-\x1f?#]*", path) is None
                        or (model is not None and not isinstance(model, str))):
                    raise FaceError("ruyi-service-malformed")
                return {"endpoint": f"http://{host}:{port}{path}", "model": model, "prompt": _DICTATE_PROMPT}
        raise FaceError("ruyi-speech-service-absent")
    except FaceError as error:
        _dictate_notice(environment, tools, "dialog-warning", "No speech server on this network")
        raise FaceError(
            "face-dictate-speech-server-absent", first_missing_signal="face-dictate-speech-server-absent",
            roster_signal=error.signal,
        ) from None


def _dictate_file(path: Path, account: pwd.struct_passwd) -> int:
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW
    try:
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        else:
            if os.geteuid() == 0:
                os.fchown(fd, account.pw_uid, account.pw_gid)
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != account.pw_uid
                or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o600):
            os.close(fd)
            raise FaceError("face-dictate-runtime-file-unsafe")
        return fd
    except OSError:
        raise FaceError("face-dictate-runtime-file-unavailable")


def _dictate_spawn(argv: Sequence[str], environment: Mapping[str, str], **kwargs: Any) -> subprocess.Popen:
    # Spawn the program itself, not runuser: the recorded PID must be pw-record.
    account = _owner()
    identity = ({"user": account.pw_uid, "group": account.pw_gid,
                 "extra_groups": os.getgrouplist(OWNER_USER, account.pw_gid)}
                if os.geteuid() == 0 else {})
    try:
        return subprocess.Popen(
            list(argv), env=dict(environment), start_new_session=True, close_fds=True,
            umask=0o077, stderr=subprocess.DEVNULL, **identity, **kwargs,
        )
    except OSError:
        raise FaceError("face-dictate-owner-exec-failed")


def _dictate_identity(pid: int, account: pwd.struct_passwd, recorder: str) -> str | None:
    try:
        proc = Path("/proc") / str(pid)
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] in {"Z", "X"}:
            return None
        if proc.stat().st_uid != account.pw_uid or (proc / "exe").resolve() != Path(recorder).resolve():
            raise FaceError("face-dictate-recorder-identity-mismatch")
        return fields[19]  # /proc stat field 22: starttime, after the parenthesized comm.
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, IndexError, ValueError):
        raise FaceError("face-dictate-recorder-identity-unavailable")


def _dictate_notice(environment: Mapping[str, str], tools: Mapping[str, str], sound: str, message: str) -> None:
    # Status only; the separate success toast carries text, never a staff receipt.
    process = _dictate_spawn(
        [tools["paplay"], f"/usr/share/sounds/freedesktop/stereo/{sound}.oga"],
        environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )
    process.poll()
    owner_run([tools["notify-send"], "ASR", message], environment, timeout=2)


def _dictate_upload() -> None:
    """Private owner child pipe, not a staff receipt; the parent bounds its entire life."""
    import http.client
    import secrets
    from urllib.parse import urlsplit
    connection = None
    try:
        config = json.load(sys.stdin)
        endpoint = urlsplit(config["endpoint"])
        boundary = "dictate-" + secrets.token_hex(16)
        prefix = b"".join(
            (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n"
             + config[key] + "\r\n").encode("utf-8")
            for key in ("model", "prompt")
            if config[key] is not None
        )
        prefix += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                   f"filename=\"dictate.wav\"\r\nContent-Type: audio/wav\r\n\r\n").encode()
        suffix = f"\r\n--{boundary}--\r\n".encode()
        constructor = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
        connection = constructor(endpoint.hostname, endpoint.port, timeout=_DICTATE_UPLOAD_SECONDS)
        fd = os.open(config["wav"], os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as audio:
            metadata = os.fstat(audio.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid():
                raise ValueError("unsafe audio")
            target = endpoint.path or "/"
            if endpoint.query:
                target += "?" + endpoint.query
            connection.putrequest("POST", target)
            connection.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            connection.putheader("Content-Length", str(len(prefix) + metadata.st_size + len(suffix)))
            connection.endheaders()
            connection.send(prefix)
            while chunk := audio.read(65536):
                connection.send(chunk)
            connection.send(suffix)
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            print(json.dumps({"signal": "face-dictate-upload-http-failed", "http_status": response.status}))
            return
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("response limit")
        result = json.loads(raw)
        text = result.get("text") if isinstance(result, dict) else None
        if not isinstance(text, str) or not text.strip():
            print(json.dumps({"signal": "face-dictate-transcription-empty"}))
            return
        print(json.dumps({"text": text}))
    except (TimeoutError, socket.timeout):
        print(json.dumps({"signal": "face-dictate-upload-timeout"}))
    except Exception:
        print(json.dumps({"signal": "face-dictate-upload-failed"}))
    finally:
        if connection is not None:
            connection.close()


def dictate(_payload: dict[str, Any]) -> Mapping[str, Any]:
    account = _owner()
    runtime = _runtime_dir(account)
    try:
        metadata = runtime.lstat()
    except OSError:
        raise FaceError("face-dictate-runtime-directory-unavailable")
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != account.pw_uid or metadata.st_mode & 0o077:
        raise FaceError("face-dictate-runtime-directory-unsafe")
    environment, _source = owner_session_environment(require_wayland=True)
    socket_path = runtime / ".ydotool_socket"
    try:
        metadata = socket_path.lstat()
        socket_ok = stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid in {0, account.pw_uid}
    except OSError:
        socket_ok = False
    if not socket_ok:
        raise FaceError("face-dictate-ydotool-socket-unavailable", ydotool_socket=str(socket_path))
    environment["YDOTOOL_SOCKET"] = str(socket_path)
    tools = {}
    for name in ("pw-record", "wl-copy", "ydotool", "notify-send", "paplay"):
        utility = shutil.which(name, path=environment["PATH"])
        if utility is None:
            raise FaceError(f"face-dictate-{name}-unavailable")
        tools[name] = utility
    pid_path = runtime / _DICTATE_PID
    # A new idle press must discover before even creating the PID/lock record.
    config = _dictate_speech_server(environment, tools) if not pid_path.exists() else None
    wav = runtime / _DICTATE_WAV
    fd = _dictate_file(pid_path, account)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FaceError("face-dictate-busy")
        record = os.pread(fd, 128, 0).decode("ascii").strip()
        pid, started = 0, ""
        if record:
            try:
                raw_pid, started = record.split()
                pid = int(raw_pid)
                if pid <= 1 or not started.isdigit():
                    raise ValueError("invalid pid")
            except ValueError:
                raise FaceError("face-dictate-pid-record-invalid")
        current = _dictate_identity(pid, account, tools["pw-record"]) if pid else None
        if current is not None and current != started:
            raise FaceError("face-dictate-recorder-identity-mismatch")
        if current is None:
            if config is None:
                config = _dictate_speech_server(environment, tools)
            audio_fd = _dictate_file(wav, account)
            os.ftruncate(audio_fd, 0)
            os.close(audio_fd)
            process = _dictate_spawn(
                [tools["pw-record"], "--rate", "16000", "--channels", "1", "--format", "s16", str(wav)],
                environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            )
            time.sleep(0.1)
            if process.poll() is not None:
                wav.unlink(missing_ok=True)
                os.ftruncate(fd, 0)
                raise FaceError("face-dictate-recorder-start-failed")
            identity = _dictate_identity(process.pid, account, tools["pw-record"])
            if identity is None:
                process.poll()
                wav.unlink(missing_ok=True)
                os.ftruncate(fd, 0)
                raise FaceError("face-dictate-recorder-start-failed")
            os.ftruncate(fd, 0)
            os.pwrite(fd, f"{process.pid} {identity}\n".encode(), 0)
            _dictate_notice(environment, tools, "message-new-instant", "On — recording")
            return {"state": "recording", "ydotool_socket": str(socket_path)}

        # A pidfd prevents a PID-reuse race between identity check and SIGINT.
        import select
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            os.ftruncate(fd, 0)
            raise FaceError("face-dictate-recorder-exited")
        try:
            if _dictate_identity(pid, account, tools["pw-record"]) != started:
                raise FaceError("face-dictate-recorder-identity-mismatch")
            signal.pidfd_send_signal(pidfd, signal.SIGINT)
            waiter = select.poll()
            waiter.register(pidfd, select.POLLIN)
            if not waiter.poll(_DICTATE_STOP_SECONDS * 1000):
                raise FaceError("face-dictate-recorder-stop-timeout", timeout_seconds=_DICTATE_STOP_SECONDS)
        finally:
            os.close(pidfd)
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass  # Another CLI invocation started it; its parent/init reaps it.
        os.ftruncate(fd, 0)
        try:
            # Re-resolve after stopping; failure also clears the stopped capture.
            config = _dictate_speech_server(environment, tools)
            _dictate_notice(environment, tools, "complete", "Off — transcribing…")
            upload_env = dict(environment, PYTHONDONTWRITEBYTECODE="1",
                              PYTHONPATH=str(Path(__file__).resolve().parents[2]))
            process = _dictate_spawn(
                [sys.executable, "-B", "-c", "from agathodaimon.face._shared import _dictate_upload; _dictate_upload()"],
                upload_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            try:
                output, _ = process.communicate(
                    json.dumps({**config, "wav": str(wav)}).encode(), timeout=_DICTATE_UPLOAD_SECONDS,
                )
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise FaceError("face-dictate-upload-timeout", timeout_seconds=_DICTATE_UPLOAD_SECONDS)
            try:
                result = json.loads(output)
            except (UnicodeError, ValueError):
                raise FaceError("face-dictate-upload-failed")
            if "signal" in result:
                if result["signal"] == "face-dictate-transcription-empty":
                    _dictate_notice(environment, tools, "dialog-warning", "No transcription returned")
                fields = {"timeout_seconds": _DICTATE_UPLOAD_SECONDS} if result["signal"].endswith("timeout") else {}
                if "http_status" in result:
                    fields["http_status"] = result["http_status"]
                raise FaceError(result["signal"], **fields)
            text = result["text"]
            copy = _dictate_spawn([tools["wl-copy"]], environment,
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            try:
                copy.communicate(text.encode("utf-8"), timeout=3)
            except subprocess.TimeoutExpired:
                copy.kill()
                copy.communicate()
                raise FaceError("face-dictate-wl-copy-timeout")
            if copy.returncode != 0:
                raise FaceError("face-dictate-wl-copy-failed")
            pasted = owner_run(
                [tools["ydotool"], "key", "29:1", "42:1", "47:1", "47:0", "42:0", "29:0"],
                environment, timeout=3,
            )
            if pasted.returncode != 0:
                raise FaceError("face-dictate-paste-failed", ydotool_socket=str(socket_path))
            owner_run([tools["notify-send"], "-t", "8000", "ASR — transcribed", text], environment, timeout=2)
            return {"state": "transcribed", "chars": len(text), "ydotool_socket": str(socket_path)}
        finally:
            wav.unlink(missing_ok=True)
    finally:
        os.close(fd)


def screenshot(payload: dict[str, Any]) -> Mapping[str, Any]:
    raw_mode = payload["mode"] if "mode" in payload else "area"
    if not isinstance(raw_mode, str) or raw_mode not in {"area", "full", "window"}:
        raise FaceError(
            "face-screenshot-mode-invalid", mode=raw_mode if isinstance(raw_mode, str) else None,
            editor=None, captured=False,
        )
    mode = raw_mode
    editor_name: str | None = None
    captured = False
    try:
        environment, socket_source, account, runtime = _screenshot_owner_environment(window=mode == "window")
        owner_path = environment["PATH"]
        grim = _screenshot_utility("grim", owner_path)
        wl_copy = _screenshot_utility("wl-copy", owner_path)
        python = _screenshot_utility("python3", owner_path)
        if grim is None:
            raise FaceError("face-screenshot-grim-unavailable")
        if wl_copy is None:
            raise FaceError("face-screenshot-wl-copy-unavailable")
        if python is None:
            raise FaceError("face-screenshot-owner-python-unavailable")

        geometry: str | None = None
        if mode == "area":
            slurp = _screenshot_utility("slurp", owner_path)
            if slurp is None:
                raise FaceError("face-screenshot-slurp-unavailable")
            geometry = _screenshot_area_geometry(slurp, environment)
            if geometry is None:
                return {
                    "ok": True, "firstMissingSignal": "none", "mode": mode,
                    "editor": None, "captured": False, "cancelled": True,
                    "detached": False, "socket_source": socket_source,
                }
        elif mode == "window":
            if environment.get("SWAYSOCK"):
                geometry = _screenshot_sway_geometry(environment)
            else:
                hyprctl = _screenshot_utility("hyprctl", owner_path)
                if hyprctl is None:
                    raise FaceError("face-screenshot-hyprctl-unavailable")
                geometry = _screenshot_hypr_geometry(environment, hyprctl)

        satty = _screenshot_utility("satty", owner_path)
        if satty is not None and not _screenshot_satty_starts(satty, environment):
            satty = None
        swappy = _screenshot_utility("swappy", owner_path) if satty is None else None
        if satty is None and swappy is None:
            raise FaceError("face-screenshot-editor-unavailable")
        wl_paste = _screenshot_utility("wl-paste", owner_path) if swappy is not None else None
        notify_send = _screenshot_utility("notify-send", owner_path) if swappy is not None and environment.get("DBUS_SESSION_BUS_ADDRESS") else None
        if swappy is not None and wl_paste is None:
            raise FaceError("face-screenshot-wl-paste-unavailable")
        if swappy is not None and notify_send is None:
            raise FaceError("face-screenshot-notification-unavailable")

        capture_path = runtime / _SCREENSHOT_CAPTURE_NAME
        capture_fd = _screenshot_prepare_capture(capture_path, environment, python)
        try:
            if geometry is None:
                capture_argv = [grim, str(capture_path)]
            else:
                capture_argv = [grim, "-g", geometry, str(capture_path)]
            captured_result = owner_run(capture_argv, environment, timeout=15)
            if captured_result.returncode != 0:
                raise FaceError("face-screenshot-grim-failed", exit=captured_result.returncode)
            raw_capture = _screenshot_capture_bytes(capture_path, capture_fd, account)
            captured = True
            copied = _screenshot_owner_run_bytes([wl_copy, "--type", "image/png"], environment, raw_capture)
            if copied.returncode != 0:
                raise FaceError("face-screenshot-wl-copy-failed", captured=True, mode=mode)
            if satty is not None:
                editor_name = "satty"
                process, _exit_code = _screenshot_spawn_with_fd(
                    [
                        python, "-c", _SCREENSHOT_SATTY_WAITER,
                        satty, str(capture_path), str(account.pw_uid), str(capture_fd),
                    ], environment, capture_fd,
                )
                return {
                    "ok": True, "firstMissingSignal": "none", "mode": mode,
                    "editor": editor_name, "captured": True, "detached": True,
                    "pid": process.pid, "socket_source": socket_source,
                }
            if swappy is not None:
                editor_name = "swappy"
                waiter_argv = [
                    python, "-c", _SCREENSHOT_SWAPPY_WAITER,
                    str(capture_path), swappy, str(Path(account.pw_dir)),
                    wl_paste or "", notify_send or "", str(account.pw_uid), str(capture_fd),
                ]
                process, _exit_code = _screenshot_spawn_with_fd(
                    waiter_argv, environment, capture_fd, input_bytes=raw_capture,
                )
                return {
                    "ok": True, "firstMissingSignal": "none", "mode": mode,
                    "editor": editor_name, "captured": True, "detached": True,
                    "pid": process.pid, "socket_source": socket_source,
                }
            raise FaceError("face-screenshot-editor-unavailable", captured=True, mode=mode)
        except FaceError as error:
            error.fields.setdefault("mode", mode)
            error.fields.setdefault("editor", editor_name)
            error.fields.setdefault("captured", captured)
            raise
        finally:
            os.close(capture_fd)
    except FaceError as error:
        error.fields.setdefault("mode", mode)
        error.fields.setdefault("editor", editor_name)
        error.fields.setdefault("captured", captured)
        raise


def _pgrep(program: str, account: pwd.struct_passwd, environment: Mapping[str, str]) -> int:
    utility = _owner_utility("pgrep")
    if utility is None:
        raise FaceError("face-app-pgrep-unavailable")
    result = _root_process_run(
        [utility, "--exact", "--uid", str(account.pw_uid), "--", program],
        environment, action="pgrep",
    )
    if result.returncode not in (0, 1):
        raise FaceError("face-app-pgrep-failed")
    return result.returncode


@contextmanager
def _runtime_lock(name: str):
    account = _owner()
    runtime = _runtime_dir(account)
    try:
        directory_fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise FaceError("owner-runtime-directory-unavailable")
    metadata = os.fstat(directory_fd)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != account.pw_uid:
        os.close(directory_fd)
        raise FaceError("owner-runtime-directory-unsafe")
    created = False
    try:
        try:
            fd = os.open(name, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
            created = True
        except OSError:
            raise FaceError("face-runtime-lock-open-failed")
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            os.close(fd)
            raise FaceError("face-runtime-lock-unsafe")
        if created and os.geteuid() == 0:
            try:
                os.fchown(fd, account.pw_uid, account.pw_gid)
                os.fchmod(fd, 0o600)
            except OSError:
                os.close(fd)
                try:
                    os.unlink(name, dir_fd=directory_fd)
                except OSError:
                    pass
                raise FaceError("face-runtime-lock-custody-failed")
        elif metadata.st_uid != account.pw_uid:
            os.close(fd)
            raise FaceError("face-runtime-lock-owner-invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            os.close(fd)
            raise FaceError("face-runtime-lock-acquire-failed")
        yield fd, runtime / name
    finally:
        try:
            if 'fd' in locals():
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        finally:
            os.close(directory_fd)


def _lock_state(fd: int) -> bool:
    value = os.pread(fd, 16, 0)
    if value in (b"", b"0", b"0\n"):
        return False
    if value in (b"1", b"1\n"):
        return True
    raise FaceError("face-runtime-lock-state-invalid")


def _write_lock_state(fd: int, state: bool) -> None:
    try:
        os.ftruncate(fd, 0)
        os.pwrite(fd, b"1" if state else b"0", 0)
        os.fsync(fd)
    except OSError:
        raise FaceError("face-runtime-lock-write-failed")


def bar(payload: dict[str, Any]) -> Mapping[str, Any]:
    action = _require_string(payload, "action", "face-bar-action-required")
    if action != "toggle":
        raise FaceError("face-bar-action-invalid")
    account = _owner()
    environment, socket_source = owner_session_environment(discover=False)
    with _runtime_lock("agathodaimon-face-waybar-toggle.lock") as (fd, lock_path):
        prior = _lock_state(fd)
        utility = _owner_utility("pkill")
        if utility is None:
            raise FaceError("face-bar-pkill-unavailable", lock_path=str(lock_path))
        result = _root_process_run(
            [utility, "--signal", "USR1", "--exact", "--uid", str(account.pw_uid), "--", "waybar"],
            environment, action="pkill",
        )
        if result.returncode != 0:
            raise FaceError(
                "face-bar-signal-failed", lock_path=str(lock_path),
                socket_source=socket_source,
            )
        _write_lock_state(fd, not prior)
    return {
        "ok": True, "firstMissingSignal": "none", "changed": True,
        "lock_path": str(lock_path), "hidden": not prior,
        "socket_source": socket_source,
    }


_COMPONENT_CHOOSER = "kcm_componentchooser"
_COMPONENT_CHOOSER_SCOPE = "agathodaimon-face-default-applications.scope"
_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE = "face-app-kcm-window-observation-unavailable"


def _component_chooser_argv() -> list[str]:
    for host in ("kcmshell6", "systemsettings"):
        executable = _owner_utility(host)
        if executable is not None:
            return [executable, _COMPONENT_CHOOSER]
    raise FaceError("face-app-kcm-host-absent", program=_COMPONENT_CHOOSER)


def _component_chooser_accessibility_bus(environment: Mapping[str, str]) -> str | None:
    from urllib.parse import unquote_to_bytes

    bus = environment.get("DBUS_SESSION_BUS_ADDRESS")
    utility = _owner_utility("busctl")
    if not bus or utility is None:
        return None
    try:
        result = owner_run(
            [utility, f"--address={bus}", "--auto-start=no", "--timeout=1s", "--json=short",
             "call", "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus", "GetAddress"],
            environment, timeout=1.5,
        )
        if result.returncode != 0:
            return None
        reply = json.loads(result.stdout)
        if not isinstance(reply, dict) or reply.get("type") != "s":
            return None
        data = reply.get("data")
        if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], str):
            return None
        address = data[0]
        # Pin one local socket, not a list that could fall through to an unchecked address.
        match = re.fullmatch(
            r"unix:path=((?:[-0-9A-Za-z_/.*]|%[0-9A-Fa-f]{2})+)(?:,guid=[0-9A-Fa-f]{32})?", address,
        )
        if not match:
            return None
        account = _owner()
        path = Path(os.fsdecode(unquote_to_bytes(match[1])))
        if _is_live_owned_socket(path, account, _runtime_dir(account)):
            return address
    except (ValueError, OSError, RecursionError):
        pass
    return None


@contextmanager
def _component_chooser_launch(argv: list[str], environment: dict[str, str]):
    account = _owner()
    runtime = _runtime_dir(account)
    environment.pop("AT_SPI_BUS_ADDRESS", None)
    accessibility = _component_chooser_accessibility_bus(environment)
    if accessibility is not None:
        environment["AT_SPI_BUS_ADDRESS"] = accessibility
    if Path(argv[0]).name == "kcmshell6":
        # The standalone KCM does not forward to System Settings. Its helpers belong to the owner bus.
        yield argv
        return

    # System Settings registers one instance per bus. A bus without activation directories
    # prevents forwarding without starting private copies of the owner's desktop services.
    runner = _owner_utility("dbus-run-session")
    if runner is None:
        raise FaceError("face-app-kcm-session-runner-absent", program=_COMPONENT_CHOOSER)
    with tempfile.NamedTemporaryFile(mode="w", dir=runtime, prefix=".agathodaimon-kcm-") as config:
        if os.geteuid() == 0:
            os.fchown(config.fileno(), account.pw_uid, account.pw_gid)
        config.write(
            '<busconfig><type>session</type>'
            f'<listen>unix:tmpdir={runtime}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow send_destination="*"/>'
            '<allow receive_sender="*"/><allow own="*"/></policy></busconfig>'
        )
        config.flush()
        yield [runner, f"--config-file={config.name}", "--", *argv]


def _component_chooser_scope_state(environment: Mapping[str, str], *, timeout: float = 0.75) -> str:
    result = _owner_systemctl(
        "show", "--property=ActiveState", "--value", _COMPONENT_CHOOSER_SCOPE,
        environment=environment, timeout=timeout,
    )
    state = result.stdout.strip()
    if result.returncode != 0 or state not in {"active", "inactive", "failed", "activating", "deactivating"}:
        raise FaceError("face-app-kcm-scope-state-unavailable")
    return state


def _component_chooser_scope_active(environment: Mapping[str, str]) -> bool:
    deadline = time.monotonic() + 2
    while (remaining := deadline - time.monotonic()) > 0:
        state = _component_chooser_scope_state(environment, timeout=min(0.75, remaining))
        if state not in {"activating", "deactivating"}:
            return state == "active"
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise FaceError("face-app-kcm-scope-state-unavailable")


def _component_chooser_pid(argv: Sequence[str]) -> int | None:
    uid = _owner().pw_uid
    command = b"\x00".join(map(os.fsencode, argv)) + b"\x00"
    executable = os.path.realpath(argv[0])
    scope_suffix = f"/{_COMPONENT_CHOOSER_SCOPE}".encode("ascii")
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if entry.stat().st_uid != uid or os.readlink(entry / "exe") != executable:
                continue
            if not any(line.endswith(scope_suffix) for line in (entry / "cgroup").read_bytes().splitlines()):
                continue
            if (entry / "cmdline").read_bytes() == command:
                return int(entry.name)
        except OSError:  # The process may have exited between observations.
            continue
    return None


def _component_chooser_sway_window(
    pid: int, environment: Mapping[str, str], *, standalone: bool, timeout: float,
) -> bool:
    # The whole query must be bounded by the remaining opening time, not a per-read IPC timeout.
    deadline = time.monotonic() + timeout
    get_tree = 4
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        def arm_timeout() -> None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
            connection.settimeout(remaining)

        def read_exact(length: int) -> bytes:
            data = bytearray()
            while len(data) < length:
                arm_timeout()
                chunk = connection.recv(length - len(data))
                if not chunk:
                    raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
                data.extend(chunk)
            return bytes(data)

        arm_timeout()
        connection.connect(environment["SWAYSOCK"])
        arm_timeout()
        connection.sendall(_SWAY_IPC_MAGIC + struct.pack("=II", 0, get_tree))
        magic, length, reply_type = struct.unpack("=6sII", read_exact(_SWAY_IPC_HEADER_SIZE))
        if magic != _SWAY_IPC_MAGIC or reply_type != get_tree or length > _SWAY_IPC_MAX_REPLY_BYTES:
            raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
        tree = json.loads(read_exact(length))
    if not isinstance(tree, dict):
        raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
    pending = [tree]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        if node.get("pid") == pid:
            if node.get("app_id") == _COMPONENT_CHOOSER or (
                not standalone and (node.get("app_id") or node.get("window"))
            ):
                return True
        for key in ("nodes", "floating_nodes"):
            children = node.get(key)
            if isinstance(children, list):
                pending.extend(children)
    return False


def _component_chooser_hypr_window(
    pid: int, utility: str, environment: Mapping[str, str], *, standalone: bool, timeout: float,
) -> bool:
    result = owner_run([utility, "-j", "clients"], environment, timeout=timeout)
    if result.returncode != 0:
        raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
    windows = json.loads(result.stdout)
    if not isinstance(windows, list):
        raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE)
    return any(
        isinstance(window, dict) and window.get("pid") == pid and window.get("mapped") is True
        and window.get("hidden") is not True
        and (window.get("class") == _COMPONENT_CHOOSER if standalone else bool(window.get("class")))
        for window in windows
    )


def _component_chooser_window_reader(
    environment: Mapping[str, str], *, standalone: bool,
) -> Callable[[int, float], bool] | None:
    if "SWAYSOCK" in environment:
        return lambda pid, timeout: _component_chooser_sway_window(
            pid, environment, standalone=standalone, timeout=timeout,
        )
    utility = _owner_utility("hyprctl")
    if utility is None:
        return None
    # Reuse the window-screenshot resolver's owner and live Hyprland socket checks.
    try:
        session, _, _, runtime = _screenshot_owner_environment(window=True)
    except FaceError:
        return None
    signature = session.get("HYPRLAND_INSTANCE_SIGNATURE")
    if not signature or _socket_path(session["WAYLAND_DISPLAY"], runtime) != _socket_path(
        environment["WAYLAND_DISPLAY"], runtime,
    ):
        return None
    observer = {**environment, "HYPRLAND_INSTANCE_SIGNATURE": signature}
    return lambda pid, timeout: _component_chooser_hypr_window(
        pid, utility, observer, standalone=standalone, timeout=timeout,
    )


def _component_chooser_kill_scope_cgroup() -> None:
    uid = _owner().pw_uid
    scope = (Path("/sys/fs/cgroup/user.slice") / f"user-{uid}.slice" / f"user@{uid}.service"
             / "app.slice" / _COMPONENT_CHOOSER_SCOPE)
    # The fixed cgroup of this owner's dedicated scope is the only kernel fallback.
    try:
        fd = os.open(scope / "cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW)
        try:
            os.write(fd, b"1")
        finally:
            os.close(fd)
    except OSError:
        pass  # A collected or unavailable cgroup is resolved by the final scope read.


def _component_chooser_stop(
    environment: Mapping[str, str], *, pending_launch: subprocess.Popen | None = None,
) -> None:
    def dispatch_finished() -> bool:
        return pending_launch is None or pending_launch.poll() is not None

    stop = ("stop", _COMPONENT_CHOOSER_SCOPE)
    result = _owner_systemctl(*stop, environment=environment, timeout=3)
    if result.returncode == 0 and dispatch_finished():
        return  # A blocking StopUnit job completed; this does not depend on a working show.
    if pending_launch is not None and pending_launch.poll() is None:
        # An unseen launcher might not have registered the scope yet. Stop that child
        # before accepting that the scope is absent, so it cannot start after refusal.
        try:
            pending_launch.terminate()
        except OSError:
            pass
    # If graceful stop stalls, finish the stop of this scope only, within the crossing's reserve.
    _owner_systemctl(
        "kill", "--kill-whom=all", "--signal=SIGKILL", _COMPONENT_CHOOSER_SCOPE,
        environment=environment, timeout=1,
    )
    result = _owner_systemctl(*stop, environment=environment, timeout=2)
    if result.returncode == 0 and dispatch_finished():
        return
    _component_chooser_kill_scope_cgroup()
    deadline = time.monotonic() + 1.5
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            if dispatch_finished() and _component_chooser_scope_state(environment, timeout=min(0.75, remaining)) == "inactive":
                return  # Even if stop or kill could not be reached, the scope is gone.
        except FaceError:
            pass
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise FaceError("face-app-stop-failed", signal_exit=result.returncode)


def _toggle_component_chooser() -> Mapping[str, Any]:
    # Leave time inside the 30 s staff crossing for a blocking stop and its escalation.
    deadline = time.monotonic() + 18
    environment, socket_source = owner_session_environment(discover=False)
    with _runtime_lock(f"agathodaimon-face-app-{_COMPONENT_CHOOSER}.lock") as (_, lock_path):
        pid = None
        # The lock serializes presses, but only this dedicated scope determines whether to close.
        if _component_chooser_scope_active(environment):
            _component_chooser_stop(environment)
        else:
            argv = _component_chooser_argv()
            environment, socket_source = owner_session_environment(
                require_wayland=True, prefer_direct_keys=("WAYLAND_DISPLAY",),
            )
            _carry_presentation_environment(environment)
            if "DBUS_SESSION_BUS_ADDRESS" not in environment:
                raise FaceError("face-app-kcm-owner-bus-unavailable", program=_COMPONENT_CHOOSER)
            standalone = Path(argv[0]).name == "kcmshell6"
            observe_window = _component_chooser_window_reader(environment, standalone=standalone)
            if observe_window is None:
                raise FaceError(_COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE, program=_COMPONENT_CHOOSER, running=False)
            missing = "face-app-kcm-window-not-observed"
            launch_attempted = False
            scope_seen = False
            process = None
            try:
                with _component_chooser_launch(argv, environment) as launch:
                    if time.monotonic() >= deadline:
                        raise FaceError(missing, program=_COMPONENT_CHOOSER, running=False)
                    launch_attempted = True
                    process, _ = owner_spawn(launch, environment, scope=_COMPONENT_CHOOSER_SCOPE)
                    while process.poll() is None and time.monotonic() < deadline:
                        observed = None
                        mapped = False
                        try:
                            observed = _component_chooser_pid(argv)
                            remaining = deadline - time.monotonic()
                            scope_seen = scope_seen or observed is not None
                            if observed is not None and remaining > 0:
                                mapped = observe_window(observed, min(1.25, remaining))
                                missing = "face-app-kcm-window-not-observed"
                        except (ValueError, OSError, RecursionError, subprocess.TimeoutExpired):
                            missing = _COMPONENT_CHOOSER_OBSERVER_UNAVAILABLE
                        if observed is not None and mapped and time.monotonic() < deadline and process.poll() is None:
                            pid = observed
                            break
                        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
                    if pid is None:
                        raise FaceError(missing, program=_COMPONENT_CHOOSER, running=False)
                    # Mapping ended the observer wait. Scope custody is a separate confirmation.
                    if _component_chooser_scope_state(environment) != "active" or process.poll() is not None:
                        raise FaceError(missing, program=_COMPONENT_CHOOSER, running=False)
            except Exception:
                if launch_attempted:
                    _component_chooser_stop(environment, pending_launch=None if scope_seen else process)
                raise
        return {
            "ok": True, "firstMissingSignal": "none", "changed": True,
            "program": _COMPONENT_CHOOSER, "running": pid is not None, "lock_path": str(lock_path),
            "socket_source": socket_source,
            **({"pid": pid} if pid is not None else {}),
        }


def app(payload: dict[str, Any]) -> Mapping[str, Any]:
    program = _require_string(payload, "id", "face-app-id-required")
    action = _require_string(payload, "action", "face-app-action-required")
    if len(program) > 128 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", program):
        raise FaceError("face-app-id-invalid")
    if action != "toggle":
        raise FaceError("face-app-action-invalid")
    if program == _COMPONENT_CHOOSER:
        return _toggle_component_chooser()
    account = _owner()
    environment, socket_source = owner_session_environment(discover=False)
    lock_name = f"agathodaimon-face-app-{program}.lock"
    with _runtime_lock(lock_name) as (fd, lock_path):
        marked = _lock_state(fd)
        running = _pgrep(program, account, environment) == 0 if marked else False
        if marked and running:
            utility = _owner_utility("pkill")
            if utility is None:
                raise FaceError("face-app-pkill-unavailable", lock_path=str(lock_path))
            result = _root_process_run(
                [utility, "--exact", "--uid", str(account.pw_uid), "--", program],
                environment, action="pkill",
            )
            stopped = False
            for attempt in range(10):
                if _pgrep(program, account, environment) == 1:
                    stopped = True
                    break
                if attempt < 9:
                    time.sleep(0.1)
            if not stopped:
                raise FaceError(
                    "face-app-stop-failed", lock_path=str(lock_path),
                    socket_source=socket_source, signal_exit=result.returncode,
                    running=True,
                )
            _write_lock_state(fd, False)
            return {
                "ok": True, "firstMissingSignal": "none", "changed": True,
                "program": program, "running": False, "lock_path": str(lock_path),
                "socket_source": socket_source,
            }
        if marked:
            # Recover a stale marker before restarting so failures stay inactive.
            _write_lock_state(fd, False)
        environment, socket_source = owner_session_environment(
            discover=True,
            prefer_direct_keys=("WAYLAND_DISPLAY",),
        )
        _carry_presentation_environment(environment)
        process, exit_code = owner_spawn([program], environment)
        post_launch = _pgrep(program, account, environment)
        if post_launch != 0:
            _write_lock_state(fd, False)
            raise FaceError(
                "face-app-process-not-observed", program=program, launched=True,
                running=False, pid=process.pid, early_exit=exit_code,
                lock_path=str(lock_path), socket_source=socket_source,
            )
        _write_lock_state(fd, True)
        return {
            "ok": True, "firstMissingSignal": "none", "changed": True,
            "program": program, "running": True, "pid": process.pid,
            "lock_path": str(lock_path), "socket_source": socket_source,
        }


def _volume_owner_switch() -> None:
    account = _owner()
    if account.pw_uid == 0:
        raise FaceError("owner-session-identity-refused")
    if os.geteuid() == account.pw_uid:
        return
    try:
        os.initgroups(OWNER_USER, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        if hasattr(os, "getresuid") and hasattr(os, "getresgid"):
            uids = os.getresuid()
            gids = os.getresgid()
        else:
            uids = (os.getuid(), os.geteuid())
            gids = (os.getgid(), os.getegid())
    except Exception:
        raise FaceError("owner-session-identity-refused") from None
    if any(uid != account.pw_uid for uid in uids) or any(gid != account.pw_gid for gid in gids):
        raise FaceError("owner-session-identity-refused")


def volume(payload: dict[str, Any]) -> Mapping[str, Any]:
    step = _require_string(payload, "step", "face-volume-step-required")
    if step not in {"+5", "-5", "mute"}:
        raise FaceError("face-volume-step-invalid")
    environment, socket_source = owner_session_environment(discover=True, enter_owner=True)
    pactl = _owner_utility("pactl")
    if pactl is None:
        raise FaceError("face-volume-pactl-unavailable", socket_source=socket_source)
    default = owner_run([pactl, "get-default-sink"], environment)
    sink = default.stdout.strip() if default.returncode == 0 else ""
    if not sink:
        listed = owner_run([pactl, "list", "short", "sinks"], environment)
        if listed.returncode == 0:
            for line in listed.stdout.splitlines():
                columns = line.split()
                if len(columns) > 1 and "hdmi" in line:
                    sink = columns[1]
                    break
    if not sink:
        raise FaceError("face-volume-sink-unavailable", socket_source=socket_source)
    commands = []
    if step == "+5":
        commands = [[pactl, "set-sink-mute", sink, "0"], [pactl, "set-sink-volume", sink, "+5%"]]
    elif step == "-5":
        commands = [[pactl, "set-sink-volume", sink, "-5%"]]
    else:
        commands = [[pactl, "set-sink-mute", sink, "toggle"]]
    for command in commands:
        result = owner_run(command, environment)
        if result.returncode != 0:
            raise FaceError("face-volume-change-failed", sink=sink, socket_source=socket_source)
    observed = owner_run([pactl, "list", "sinks"], environment)
    if observed.returncode != 0:
        raise FaceError("face-volume-readback-failed", sink=sink, socket_source=socket_source)
    in_sink = False
    mute: bool | None = None
    level: int | None = None
    for line in observed.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Name:"):
            in_sink = stripped.split(":", 1)[1].strip() == sink
            continue
        if not in_sink:
            continue
        if stripped.startswith("Mute:") and mute is None:
            mute_value = stripped.split(":", 1)[1].strip().lower()
            if mute_value not in {"yes", "no"}:
                raise FaceError("face-volume-mute-readback-invalid", sink=sink, socket_source=socket_source)
            mute = mute_value == "yes"
        if stripped.startswith("Volume:") and level is None:
            match = re.search(r"(\d+)%", stripped)
            if match:
                level = int(match.group(1))
        if stripped.startswith("Formats:"):
            break
    if mute is None or level is None:
        raise FaceError("face-volume-readback-invalid", sink=sink, socket_source=socket_source)
    notify = {"available": False, "ok": None}
    dunstify = _owner_utility("dunstify")
    if dunstify is not None:
        notify_value = 0 if mute else level
        notify_text = "Muted" if mute else f"{level}%"
        notified = _benchmark_call(
            "staff.notify",
            lambda: owner_run([
                # Short flags and the stack-tag hint: dunst 1.12 (Debian) and 1.13 (Arch) both accept these.
                dunstify, "-a", "volume", "-r", "91190", "-u", "low", "-t", "1200",
                "-h", f"int:value:{notify_value}", "-h", "string:x-dunst-stack-tag:volume",
                "Volume", notify_text,
            ], environment, timeout=5),
            success=lambda result: isinstance(result, subprocess.CompletedProcess) and result.returncode == 0,
        )
        notify = {"available": True, "ok": notified.returncode == 0}
    return {"ok": True, "firstMissingSignal": "none", "sink": sink, "level": level, "mute": mute, "notification": notify, "socket_source": socket_source}


def _bars(pct: int) -> str:
    filled = max(0, min(4, (int(pct) + 24) // 25))
    return "▰" * filled + "▱" * (4 - filled)


def _class_for(pct: int) -> str:
    if pct >= 85:
        return "high"
    if pct >= 60:
        return "medium"
    return "low"


def _cpu_percent() -> int:
    def sample() -> tuple[int, int]:
        try:
            fields = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0].split()
            values = [int(item) for item in fields[1:9]]
        except (OSError, IndexError, ValueError):
            raise FaceError("face-meter-cpu-observation-failed")
        if len(values) != 8:
            raise FaceError("face-meter-cpu-observation-invalid")
        user, nice, system, idle, iowait, irq, softirq, steal = values
        return sum(values), idle + iowait
    total1, idle1 = sample()
    time.sleep(0.25)
    total2, idle2 = sample()
    delta_total = total2 - total1
    delta_idle = idle2 - idle1
    return (100 * (delta_total - delta_idle) // delta_total) if delta_total > 0 else 0


def _run_text(argv: Sequence[str], signal: str) -> str:
    try:
        result = nidus_run(list(argv), timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise FaceError(signal)
    if result.returncode != 0:
        raise FaceError(signal)
    return result.stdout


def _memory_values() -> tuple[int, int]:
    text = _run_text(["free", "-m"], "face-meter-ram-command-failed")
    row = next((line.split() for line in text.splitlines() if line.strip().startswith("Mem:")), None)
    if row is None or len(row) < 3:
        raise FaceError("face-meter-ram-observation-invalid")
    try:
        return int(row[1]), int(row[2])
    except ValueError:
        raise FaceError("face-meter-ram-observation-invalid")


def _disk_values() -> tuple[int, int, int]:
    text = _run_text(["df", "-Pm", "/"], "face-meter-disk-command-failed")
    rows = [line.split() for line in text.splitlines() if line.strip()]
    if len(rows) < 2 or len(rows[1]) < 6:
        raise FaceError("face-meter-disk-observation-invalid")
    try:
        used, total = int(rows[1][2]), int(rows[1][1])
        percent = int(rows[1][4].rstrip("%"))
    except ValueError:
        raise FaceError("face-meter-disk-observation-invalid")
    return used, total, percent


def _temp_c() -> int | None:
    for hwmon in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        try:
            if (hwmon / "name").read_text(encoding="utf-8").strip() != "coretemp":
                continue
        except OSError:
            continue
        for label in sorted(hwmon.glob("temp*_label")):
            try:
                if label.read_text(encoding="utf-8").strip() == "Package id 0":
                    input_path = Path(str(label)[:-6] + "_input")
                    return (int(input_path.read_text(encoding="ascii").strip()) + 500) // 1000
            except (OSError, ValueError):
                continue
        try:
            return (int((hwmon / "temp1_input").read_text(encoding="ascii").strip()) + 500) // 1000
        except (OSError, ValueError):
            continue
    for zone in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
        try:
            zone_type = (zone / "type").read_text(encoding="utf-8").strip()
            if zone_type not in {"x86_pkg_temp", "acpitz"}:
                continue
            raw = int((zone / "temp").read_text(encoding="ascii").strip())
            return (raw + 500) // 1000
        except (OSError, ValueError):
            continue
    return None


def meter(payload: dict[str, Any]) -> Mapping[str, Any]:
    kind = _require_string(payload, "kind", "face-meter-kind-required")
    if kind not in {"cpu", "ram", "disk"}:
        raise FaceError("face-meter-kind-invalid")
    if kind == "cpu":
        pct = _cpu_percent()
        text = f"CPU {_bars(pct)}"
        class_name = _class_for(pct)
        tooltip = f"CPU: {pct}%"
        celsius = _temp_c()
        if celsius is not None:
            tooltip += f" · {celsius}°C"
        return {"ok": True, "firstMissingSignal": "none", "text": text, "tooltip": tooltip, "class": class_name, "value": pct}
    if kind == "ram":
        total, used = _memory_values()
        if total <= 0:
            raise FaceError("face-meter-ram-total-invalid")
        pct = used * 100 // total
        return {"ok": True, "firstMissingSignal": "none", "text": f"RAM {_bars(pct)}", "tooltip": f"RAM: {pct}% ({used}/{total} MiB)", "class": _class_for(pct), "value": pct}
    if kind == "disk":
        used, total, pct = _disk_values()
        if total <= 0:
            raise FaceError("face-meter-disk-total-invalid")
        return {"ok": True, "firstMissingSignal": "none", "text": f"DSK {_bars(pct)}", "tooltip": f"Disk /: {pct}% ({used}/{total} MiB)", "class": _class_for(pct), "value": pct}


def _load_optional_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
        return None


def _item_name(value: Any, fallback: str) -> str:
    if not isinstance(value, dict):
        return fallback
    return str(value.get("description") or value.get("name") or value.get("hotfix_id") or value.get("id") or fallback)


def badge(payload: dict[str, Any]) -> Mapping[str, Any]:
    feed_path = os.environ.get("HARMONIA_FEED_PATH")
    receipt_override = os.environ.get("HARMONIA_RECEIPT_DIR")
    receipt_dir = Path(receipt_override) if receipt_override is not None else Path("/var/lib/harmonia/receipts/hometv-update-latest")
    if receipt_override is None and not receipt_dir.exists():
        receipt_dir = receipt_dir.parent / "tv-update-latest"
    subscription_path = Path(os.environ.get("HARMONIA_SUBSCRIPTION_PATH", "/var/lib/harmonia/subscription.json"))
    try:
        if feed_path is not None:
            feed_text = Path(feed_path).read_text(encoding="utf-8")
        else:
            argv = ["/usr/local/bin/harmonia", "interactable", "list", "--json"]
            if os.geteuid() != 0:
                argv = ["sudo", "-n", *argv]
            feed_text = nidus_run(argv, check=True, timeout=None).stdout
        feed = json.loads(feed_text)
    except (OSError, UnicodeError, ValueError, RecursionError, subprocess.SubprocessError):
        raise FaceError("harmonia-feed-observation-failed")
    if not isinstance(feed, dict):
        raise FaceError("harmonia-feed-object-required")
    if feed.get("schema") == "harmonia.receipt.v1":
        if feed.get("ok") is False:
            raise FaceError("harmonia-feed-observation-failed")
        payload = feed.get("payload")
        if not isinstance(payload, dict):
            raise FaceError("harmonia-feed-object-required")
        rows = payload.get("interactables", [])
    else:
        rows = feed.get("interactables", [])
    pending = [
        row["target_path"].strip()
        for row in rows
        if isinstance(row, dict)
        and isinstance(row.get("target_path"), str)
        and row["target_path"].strip()
        and not row.get("silenced")
        and not row.get("has_run")
    ] if isinstance(rows, list) else []
    subscription = _load_optional_json(subscription_path)
    hotfix_ledger = subscription.get("hotfix_ledger", {}) if isinstance(subscription, dict) else {}
    if not isinstance(hotfix_ledger, dict):
        hotfix_ledger = {}
    hotfixes: list[str] = []
    hotfix_dir = receipt_dir / "hotfixes"
    try:
        receipt_paths = sorted(hotfix_dir.glob("*.json")) if hotfix_dir.is_dir() else []
    except OSError:
        receipt_paths = []
    for path in receipt_paths:
        item = _load_optional_json(path)
        if not isinstance(item, dict):
            continue
        hotfix_id = str(item.get("hotfix_id") or path.stem)
        unresolved = item.get("lifecycle") == "blocked" or (
            item.get("eligibility_comparison") == "nonempty" and hotfix_id not in hotfix_ledger
        )
        if unresolved:
            hotfixes.append(_item_name(item, hotfix_id))
    ledger_path = receipt_dir.parent / "hometv-ledger.jsonl"
    if not ledger_path.exists():
        ledger_path = receipt_dir.parent / "tv-ledger.jsonl"
    entries: list[dict[str, Any]] = []
    try:
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            try:
                value = json.loads(line)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if isinstance(value, dict) and isinstance(value.get("run_id"), str):
                entries.append(value)
    except (OSError, UnicodeError):
        pass
    latest_run_id = entries[-1]["run_id"] if entries else None
    failed_modules = [
        str(entry.get("module_id") or "unnamed module")
        for entry in entries
        if entry.get("run_id") == latest_run_id and entry.get("ok") is False
    ]
    if hotfixes:
        state = "bad"
        tooltip = "An update needs attention"
    elif failed_modules:
        state = "bad"
        tooltip = "Last update failed"
    elif pending:
        state = "medium"
        waiting = "1 update waiting" if len(pending) == 1 else f"{len(pending)} updates waiting"
        tooltip = waiting + "\n" + "\n".join(f"• {path}" for path in pending)
    else:
        state = "good"
        tooltip = "Up to date"
    return {
        "ok": True, "firstMissingSignal": "none", "text": "󰚰", "class": state,
        "tooltip": tooltip, "pending_count": len(pending),
        "hotfix_count": len(hotfixes), "failed_module_count": len(failed_modules),
    }


def _cache_input_observation(home: Path, cache_directory: Path) -> dict[str, Any]:
    errors: list[str] = []
    cache_mtimes: list[int] = []
    try:
        with os.scandir(cache_directory) as items:
            for item in items:
                if not item.name.startswith("ksycoca6_"):
                    continue
                try:
                    metadata = item.stat(follow_symlinks=False)
                    if stat.S_ISREG(metadata.st_mode):
                        cache_mtimes.append(metadata.st_mtime_ns)
                except OSError:
                    errors.append("launcher-cache-cache-stat-failed")
    except FileNotFoundError:
        pass
    except OSError:
        errors.append("launcher-cache-cache-directory-observation-failed")
    newest_input = 0
    input_count = 0
    for directory in (home / ".local/share/applications", Path("/usr/local/share/applications"), Path("/usr/share/applications")):
        if not directory.exists():
            continue
        def onerror(_error: OSError) -> None:
            errors.append("launcher-cache-desktop-input-observation-failed")
        try:
            for current, _dirs, files in os.walk(directory, onerror=onerror, followlinks=False):
                for filename in files:
                    if not filename.endswith(".desktop"):
                        continue
                    path = Path(current) / filename
                    try:
                        metadata = path.stat()
                        if stat.S_ISREG(metadata.st_mode):
                            newest_input = max(newest_input, metadata.st_mtime_ns)
                            input_count += 1
                    except OSError:
                        errors.append("launcher-cache-desktop-input-stat-failed")
        except OSError:
            errors.append("launcher-cache-desktop-input-observation-failed")
    cache_mtime = max(cache_mtimes) if cache_mtimes else None
    state = "Empty" if cache_mtime is not None and cache_mtime >= newest_input else "Different"
    return {
        "state": state, "cache_mtime_ns": cache_mtime,
        "newest_desktop_input_mtime_ns": newest_input,
        "cache_count": len(cache_mtimes), "desktop_input_count": input_count,
        "errors": errors,
    }


def _safe_native_target(path: Path, home: Path) -> bool:
    try:
        relative = path.relative_to(home)
        current = home
        for part in relative.parts[:-1]:
            current = current / part
            try:
                metadata = os.lstat(current)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                return False
        return True
    except ValueError:
        return False


def bounded_stderr_tail(stderr: str | bytes | None) -> str | None:
    if not stderr:
        return None
    text = stderr.decode("utf-8", errors="replace") if isinstance(stderr, bytes) else stderr
    text = "\n".join(text.splitlines()[-20:])
    text = _SECRET_ASSIGNMENT.sub(r"\1\2[redacted]", text)
    text = _BEARER_VALUE.sub(r"\1[redacted]", text)
    text = _BASIC_VALUE.sub(r"\1[redacted]", text)
    text = _URL_USERINFO.sub(r"\1[redacted]@", text)
    return text[-4096:] or None


def refresh_launcher_cache(home: Path | None = None) -> dict[str, Any]:
    """Run the shared four-step native desktop-cache refresh as owner argv."""
    selected_home = home or owner_home()
    environment, _source = owner_session_environment(home=selected_home, discover=False)
    applications = selected_home / ".local/share/applications"
    ksycoca_directory = selected_home / ".cache"
    wofi_cache = selected_home / ".local/state/hometv-launcher/wofi-drun-cache"
    steps: list[dict[str, Any]] = []
    stderr_parts: list[str] = []

    def command_step(step_name: str, utility_name: str, arguments: Sequence[str]) -> None:
        utility = _owner_utility(utility_name)
        if utility is None:
            steps.append({"name": step_name, "outcome": "failed", "signal": f"launcher-cache-{step_name}-utility-missing"})
            return
        result = owner_run([utility, *arguments], environment, timeout=60)
        stderr = bounded_stderr_tail(result.stderr)
        if stderr:
            stderr_parts.append(stderr)
        steps.append({
            "name": step_name, "outcome": "succeeded" if result.returncode == 0 else "failed",
            "exit": result.returncode,
            **({"stderr_tail": stderr} if stderr else {}),
            **({"signal": f"launcher-cache-{step_name}-failed"} if result.returncode != 0 else {}),
        })

    def remove_step(step_name: str, paths: Sequence[Path]) -> None:
        rm = _owner_utility("rm")
        if rm is None:
            steps.append({"name": step_name, "outcome": "failed", "signal": f"launcher-cache-{step_name}-rm-unavailable"})
            return
        if not paths:
            steps.append({"name": step_name, "outcome": "succeeded", "count": 0, "changed": False})
            return
        result = owner_run([rm, "-f", "--", *[str(path) for path in paths]], environment, timeout=30)
        stderr = bounded_stderr_tail(result.stderr)
        if stderr:
            stderr_parts.append(stderr)
        steps.append({
            "name": step_name, "outcome": "succeeded" if result.returncode == 0 else "failed",
            "count": len(paths), "exit": result.returncode,
            **({"stderr_tail": stderr} if stderr else {}),
            **({"signal": f"launcher-cache-{step_name}-failed"} if result.returncode != 0 else {}),
        })

    # Preserve the native script's ordered work, but keep every operation in argv.
    command_step("update-desktop-database", "update-desktop-database", [str(applications)])
    try:
        if ksycoca_directory.is_symlink() or not _safe_native_target(ksycoca_directory, selected_home):
            raise FaceError("launcher-cache-ksycoca-directory-unsafe")
        matches = sorted(path for path in ksycoca_directory.iterdir() if path.name.startswith("ksycoca6_")) if ksycoca_directory.is_dir() else []
        remove_step("remove-ksycoca-cache", matches)
    except (OSError, FaceError):
        steps.append({"name": "remove-ksycoca-cache", "outcome": "failed", "signal": "launcher-cache-ksycoca-observation-failed"})
    command_step("kbuildsycoca6", "kbuildsycoca6", ["--noincremental"])
    try:
        if not _safe_native_target(wofi_cache, selected_home):
            raise FaceError("launcher-cache-wofi-cache-path-unsafe")
        remove_step("remove-wofi-cache", [wofi_cache])
    except (OSError, FaceError):
        steps.append({"name": "remove-wofi-cache", "outcome": "failed", "signal": "launcher-cache-wofi-remove-failed"})

    failures = [step for step in steps if step.get("outcome") != "succeeded"]
    aggregate_exit = 0 if not failures else next((step.get("exit") for step in failures if isinstance(step.get("exit"), int)), 1)
    return {"exit": aggregate_exit, "ok": not failures, "steps": steps, "stderr": "\n".join(stderr_parts) or None}


def launcher_cache(payload: dict[str, Any]) -> Mapping[str, Any]:
    action = _require_string(payload, "action", "face-launcher-cache-action-required")
    if action not in {"check", "apply"}:
        raise FaceError("face-launcher-cache-action-invalid")
    home = owner_home()
    cache_directory = launcher_cache_directory(home)
    if action == "check":
        observed = _cache_input_observation(home, cache_directory)
        errors = observed["errors"]
        return {
            "ok": not errors, "firstMissingSignal": errors[0] if errors else "none",
            "action": "check", "target": {"home": str(home), "cache_directory": str(cache_directory)},
            "observed": observed, "state": observed["state"], "changed": False,
        }
    before = _cache_input_observation(home, cache_directory)
    refresh = refresh_launcher_cache(home)
    final = _cache_input_observation(home, cache_directory)
    converged = final["state"] == "Empty" and not final["errors"]
    before_ok = not before["errors"]
    first_failure = next((step.get("signal") for step in refresh["steps"] if step.get("outcome") != "succeeded"), None)
    if first_failure is None and not before_ok:
        first_failure = before["errors"][0]
    if first_failure is None and final["errors"]:
        first_failure = final["errors"][0]
    if first_failure is None and not converged:
        first_failure = "launcher-cache-not-converged"
    return {
        "ok": first_failure is None, "firstMissingSignal": first_failure or "none",
        "action": "apply", "target": {"home": str(home), "cache_directory": str(cache_directory)},
        "changed": before.get("state") != final.get("state"),
        "observed": before, "could_change": {"state": "Empty", "path": str(cache_directory)},
        "attempt": {"attempted": True, "exit": refresh["exit"], "steps": refresh["steps"]},
        "final": {**final, "converged": converged},
    }
