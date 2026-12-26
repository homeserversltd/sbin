"""Panel and application controls, including the default-applications chooser."""
from __future__ import annotations

import json
import os
import pwd
import re
import socket
import stat
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agathodaimon._nidus.lock import acquire_fd, release_fd

from agathodaimon.face._capture_env import _screenshot_owner_environment
from agathodaimon.face._session import (
    FaceError, _carry_presentation_environment, _is_live_owned_socket, _owner, _owner_systemctl,
    _owner_utility, _require_string, _root_process_run, _runtime_dir, _socket_path, owner_run,
    owner_session_environment, owner_spawn,
)
from agathodaimon.face._sway import (
    _SWAY_IPC_HEADER_SIZE, _SWAY_IPC_MAGIC, _SWAY_IPC_MAX_REPLY_BYTES,
)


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
    try:
        try:
            fd = os.open(name, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
        except OSError:
            raise FaceError("face-runtime-lock-open-failed")
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise FaceError("face-runtime-lock-unsafe")
            if os.geteuid() == 0:
                try:
                    os.fchown(fd, account.pw_uid, account.pw_gid)
                    os.fchmod(fd, 0o600)
                except OSError:
                    try:
                        os.unlink(name, dir_fd=directory_fd)
                    except OSError:
                        pass
                    raise FaceError("face-runtime-lock-custody-failed")
            elif metadata.st_uid != account.pw_uid:
                raise FaceError("face-runtime-lock-owner-invalid")
            try:
                acquire_fd(fd)
            except OSError:
                raise FaceError("face-runtime-lock-acquire-failed")
            try:
                yield fd, runtime / name
            finally:
                release_fd(fd)
        finally:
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
