"""Owner Sway socket discovery and IPC launch coordinates."""
from __future__ import annotations

import os
import pwd
import selectors
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Collection, Sequence

from agathodaimon._nidus.privilege import account_switch_prefix
from ._session import OWNER_USER as OWNER

MAX_PROC_SCAN = 16384
MAX_ENV_BYTES = 64 * 1024
MAX_RUNTIME_ENTRIES = 128
MAX_COMMAND_BYTES = 256 * 1024
COMMAND_TIMEOUT = 3.0


def _owner_uid() -> int:
    return pwd.getpwnam(OWNER).pw_uid


def _owner_processes(name: str | Collection[str]) -> list[int] | None:
    names = {name} if isinstance(name, str) else set(name)
    try:
        uid = _owner_uid()
        found: list[int] = []
        with os.scandir("/proc") as proc:
            for index, entry in enumerate(proc):
                if index >= MAX_PROC_SCAN:
                    return None
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    if os.stat(entry.path).st_uid != uid:
                        continue
                    with open(f"/proc/{pid}/comm", "rb") as stream:
                        command = stream.read(128).decode("utf-8", "replace").strip()
                except (OSError, ValueError):
                    continue
                if command in names:
                    found.append(pid)
        return sorted(found)
    except (OSError, KeyError):
        return None


def _process_coordinates(pid: int) -> dict[str, str] | None:
    """Read only Sway's IPC/runtime coordinates; never retain or return its environment."""
    wanted = {b"SWAYSOCK", b"XDG_RUNTIME_DIR"}
    try:
        with open(f"/proc/{pid}/environ", "rb") as stream:
            raw = stream.read(MAX_ENV_BYTES + 1)
        if len(raw) > MAX_ENV_BYTES:
            return None
        coordinates: dict[str, str] = {}
        for item in raw.split(b"\0"):
            key, separator, value = item.partition(b"=")
            if separator and key in wanted:
                coordinates[key.decode("ascii")] = value.decode("utf-8")
        return coordinates
    except (OSError, UnicodeDecodeError):
        return None


def _socket_is_owned(socket_path: Path, runtime: Path, uid: int, pid: int) -> bool:
    try:
        if not socket_path.is_absolute() or socket_path.parent != runtime:
            return False
        if any(part in {".", ".."} for part in socket_path.parts):
            return False
        if str(pid) not in socket_path.name.split(".") or str(uid) not in socket_path.name.split("."):
            return False
        metadata = socket_path.lstat()
        return stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == uid
    except OSError:
        return False


def _sway_socket_for(pid: int, uid: int) -> str | None:
    runtime = Path(f"/run/user/{uid}")
    try:
        runtime_info = runtime.lstat()
        if not stat.S_ISDIR(runtime_info.st_mode) or runtime_info.st_uid != uid:
            return None
    except OSError:
        return None
    coordinates = _process_coordinates(pid) or {}
    if coordinates.get("XDG_RUNTIME_DIR") not in {None, str(runtime)}:
        return None
    advertised = coordinates.get("SWAYSOCK")
    if advertised:
        candidate = Path(advertised)
        if _socket_is_owned(candidate, runtime, uid, pid):
            return str(candidate)
    matches: list[Path] = []
    try:
        with os.scandir(runtime) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_RUNTIME_ENTRIES:
                    break
                if "sway-ipc" not in entry.name or str(pid) not in entry.name.split("."):
                    continue
                candidate = Path(entry.path)
                if _socket_is_owned(candidate, runtime, uid, pid):
                    matches.append(candidate)
    except OSError:
        return None
    return str(matches[0]) if len(matches) == 1 else None


def select_backend() -> dict[str, Any] | None:
    """Sway requires one owner-owned live IPC socket."""
    sway_pids = _owner_processes("sway")
    if sway_pids is None or not sway_pids:
        return None
    try:
        uid = _owner_uid()
    except KeyError:
        return None
    valid = [(pid, _sway_socket_for(pid, uid)) for pid in sway_pids]
    valid = [(pid, socket_path) for pid, socket_path in valid if socket_path]
    if len(valid) != 1:
        return None
    pid, socket_path = valid[0]
    return {"kind": "sway", "pid": pid, "socket": socket_path, "owner_process_count": len(sway_pids)}

def bounded_command(argv: Sequence[str], *, runtime: str | None = None,
                     socket_path: str | None = None) -> dict[str, Any]:
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
    if runtime is not None:
        env["XDG_RUNTIME_DIR"] = runtime
    if socket_path is not None:
        env["SWAYSOCK"] = socket_path
    process: subprocess.Popen[bytes] | None = None
    selector = selectors.DefaultSelector()
    streams: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        process = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                   close_fds=True)
        assert process.stdout is not None and process.stderr is not None
        os.set_blocking(process.stdout.fileno(), False)
        os.set_blocking(process.stderr.fileno(), False)
        pipe_by_label = {"stdout": process.stdout, "stderr": process.stderr}
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + COMMAND_TIMEOUT
        timed_out = False
        too_large = False
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                process.kill()
                break
            events = selector.select(min(remaining, 0.1))
            if not events and process.poll() is not None:
                # A final read drains pipe EOF without waiting for another process event.
                events = [(key, None) for key in list(selector.get_map().values())]
            for key, _mask in events:
                label = key.data
                try:
                    chunk = os.read(key.fd, 4096)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    selector.unregister(key.fileobj)
                    pipe_by_label[label].close()
                    continue
                if len(streams[label]) + len(chunk) > MAX_COMMAND_BYTES:
                    too_large = True
                    process.kill()
                    selector.unregister(key.fileobj)
                    pipe_by_label[label].close()
                    break
                streams[label].extend(chunk)
            if too_large:
                break
        if timed_out or too_large:
            for key in list(selector.get_map().values()):
                try:
                    selector.unregister(key.fileobj)
                    pipe_by_label[key.data].close()
                except (KeyError, OSError):
                    pass
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            signal = "command-timeout" if timed_out else "command-output-limit"
            return {"ok": False, "signal": signal, "returncode": process.returncode,
                    "stdout": "", "stderr": signal}
        returncode = process.wait(timeout=0.2)
        stdout = bytes(streams["stdout"]).decode("utf-8", "replace")
        stderr = bytes(streams["stderr"]).decode("utf-8", "replace")
        return {"ok": returncode == 0, "signal": None if returncode == 0 else "command-failed",
                "returncode": returncode, "stdout": stdout, "stderr": stderr}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        return {"ok": False, "signal": f"command-unavailable:{type(exc).__name__}",
                "returncode": None, "stdout": "", "stderr": ""}
    finally:
        selector.close()
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

def sway_argv(socket_path: str, command: Sequence[str]) -> tuple[list[str], str, int]:
    euid = os.geteuid()
    account = pwd.getpwnam(OWNER) if euid == 0 else None
    uid = account.pw_uid if account is not None else _owner_uid()
    runtime = f"/run/user/{uid}"
    if account is not None and euid != uid:
        argv = [*account_switch_prefix(account, runuser="runuser"), "/usr/bin/env", f"XDG_RUNTIME_DIR={runtime}",
                f"SWAYSOCK={socket_path}", "swaymsg", "-s", socket_path, *command]
    else:
        argv = ["swaymsg", "-s", socket_path, *command]
    return argv, runtime, uid
