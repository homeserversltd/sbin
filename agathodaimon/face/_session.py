"""Owner identity, session discovery, process launch, and FaceDoor receipts."""
from __future__ import annotations

import ast
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agathodaimon import _load_trace
from agathodaimon._envelope import EnvelopeError, Request, attach, read
from agathodaimon._nidus.privilege import setpriv_prefix
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt import emit


OWNER_USER = "owner"
DEFAULT_OWNER_HOME = "/home/owner"


class FaceError(ValueError):
    def __init__(self, signal: str, **fields: Any):
        super().__init__(signal)
        self.signal = signal
        self.fields = fields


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
    prefix = setpriv_prefix(account)
    if prefix is None:
        runuser = shutil.which("runuser") or "/usr/sbin/runuser"
        if not Path(runuser).is_file():
            raise FaceError("owner-runuser-unavailable")
        prefix = [runuser, "-u", OWNER_USER, "--"]
    env_program = "/usr/bin/env"
    assignments = [f"{key}={value}" for key, value in sorted(environment.items())]
    return [*prefix, env_program, *assignments, *command], {"PATH": os.environ.get("PATH", os.defpath)}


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
