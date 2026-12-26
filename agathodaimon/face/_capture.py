"""Screenshot capture, geometry, and editor process lifecycle."""
from __future__ import annotations

import json
import os
import pwd
import re
import signal
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from agathodaimon._nidus.lock import acquire_fd

from agathodaimon.face._capture_env import _screenshot_owner_environment, _screenshot_utility
from agathodaimon.face._session import FaceError, _owner, owner_run, owner_session_command
from agathodaimon.face._sway import _sway_json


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
            acquire_fd(fd, blocking=False)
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
