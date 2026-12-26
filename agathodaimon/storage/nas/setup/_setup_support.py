"""NAS setup inputs, configuration, command execution, and receipts."""
from __future__ import annotations

import json
import os
import posixpath
import pwd
import grp
import re
import signal
import stat
import subprocess
import sys
import io
from pathlib import Path
from typing import Any, Sequence

try:
    from _envelope import EnvelopeError, attach as attach_envelope, read as read_envelope
except ModuleNotFoundError as error:
    if error.name != "_envelope":
        raise
    from agathodaimon._envelope import EnvelopeError, attach as attach_envelope, read as read_envelope
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.run import popen
from agathodaimon.storage.nas.runtime import command_argv, Refusal, ROLE, runtime_path

MAX_INPUT = 65536

_SAFE_DEVICE = re.compile(r"^/dev/[A-Za-z0-9._-]{1,128}$")
_SAFE_NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_OCTAL_MODE = re.compile(r"^(?:0?[0-7]{3})$")


class Interrupted(Refusal):
    pass


def _safe_step(value: str) -> str:
    return value if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", value) else "unknown"


def _stop_process_group(process: subprocess.Popen[bytes]) -> bool:
    previous = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[signum] = signal.signal(signum, signal.SIG_IGN)
        except ValueError:
            pass
    try:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                return False
        return True
    finally:
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except ValueError:
                pass


def _run(argv: Sequence[str], input_data: bytes | None = None, timeout: int = 60,
         step: str | None = None) -> subprocess.CompletedProcess[bytes]:
    """Capture child output internally and reap its entire process group."""
    command_step = _safe_step(step or os.path.basename(argv[0]))
    safe_argv = list(command_argv(argv))
    process = None
    try:
        process = popen(safe_argv, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        stdout, stderr = process.communicate(input=input_data, timeout=timeout)
        return subprocess.CompletedProcess(safe_argv, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        if process is not None:
            if not _stop_process_group(process):
                raise Refusal("agathodaimon-nas-command-group-unreaped", command_step, process.returncode)
            return_code = process.returncode
        else:
            return_code = None
        raise Refusal("agathodaimon-nas-command-timeout", command_step, return_code)
    except Interrupted:
        if process is not None:
            if not _stop_process_group(process):
                raise Refusal("agathodaimon-nas-command-group-unreaped", command_step)
        raise
    except OSError:
        if process is not None and not _stop_process_group(process):
            raise Refusal("agathodaimon-nas-command-group-unreaped", command_step)
        raise Refusal("agathodaimon-nas-command-unavailable", command_step)


def _record(receipt: dict[str, Any], step: str, ok: bool, **readback: Any) -> None:
    receipt["steps"].append({"step": _safe_step(step), "ok": bool(ok), "readback": readback})


def _command(receipt: dict[str, Any], step: str, argv: Sequence[str], input_data: bytes | None = None,
             timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
    result = _run(argv, input_data=input_data, timeout=timeout)
    _record(receipt, step, result.returncode == 0, rc=result.returncode)
    if result.returncode != 0:
        raise Refusal("agathodaimon-nas-command-failed", step, result.returncode)
    return result


def _decode_output(result: subprocess.CompletedProcess[bytes], step: str) -> str:
    try:
        return result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise Refusal("agathodaimon-nas-readback-invalid", step, result.returncode)


def _read_regular_nofollow(path: str, maximum: int = 1024 * 1024) -> tuple[bytes, os.stat_result]:
    path = str(runtime_path(path))
    parts = Path(path).parts
    if not Path(path).is_absolute() or any(p in {".", ".."} for p in parts):
        raise OSError("unsafe-path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open("/", dir_flags)
    file_fd: int | None = None
    try:
        for part in parts[1:-1]:
            next_fd = os.open(part, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=fd)
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
            raise OSError("not-bounded-regular-file")
        chunks: list[bytes] = []
        size = 0
        while size <= maximum:
            chunk = os.read(file_fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > maximum:
            raise OSError("file-too-large")
        return b"".join(chunks), metadata
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(fd)


def _parse_config(value: Any, mountpoint: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Refusal("agathodaimon-nas-config-invalid", "config-preflight")
    global_ = value.get("global")
    permissions = global_.get("permissions") if isinstance(global_, dict) else None
    nas = permissions.get("nas") if isinstance(permissions, dict) else None
    if not isinstance(nas, dict):
        raise Refusal("agathodaimon-nas-config-invalid", "config-preflight")
    base = nas.get("basePath")
    if (not isinstance(base, str) or not base.startswith("/") or base.startswith("//") or "\x00" in base
            or posixpath.normpath(base) != base or any(p in {".", ".."} for p in base.split("/"))):
        raise Refusal("agathodaimon-nas-config-base-invalid", "config-preflight")
    applications = nas.get("applications")
    if not isinstance(applications, dict) or not applications:
        raise Refusal("agathodaimon-nas-config-applications-invalid", "config-preflight")
    included = nas.get("includedPermissions", {})
    if not isinstance(included, dict):
        raise Refusal("agathodaimon-nas-config-included-invalid", "config-preflight")
    included_users = included.get("user", [])
    included_groups = included.get("group", [])
    if not isinstance(included_users, list) or not isinstance(included_groups, list):
        raise Refusal("agathodaimon-nas-config-included-invalid", "config-preflight")
    for user in included_users:
        _resolve_user(user)
    for group in included_groups:
        _resolve_group(group)
    compiled: list[dict[str, Any]] = []
    for app_name, app in sorted(applications.items()):
        if not isinstance(app_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", app_name) or not isinstance(app, dict):
            raise Refusal("agathodaimon-nas-config-application-invalid", "config-preflight")
        user, group, mode = app.get("user"), app.get("group"), app.get("permissions")
        uid, user_name = _resolve_user(user)
        gid, group_name = _resolve_group(group)
        if isinstance(mode, bool) or not (isinstance(mode, str) and _OCTAL_MODE.fullmatch(mode)):
            if not isinstance(mode, int) or mode < 0 or mode > 0o777:
                raise Refusal("agathodaimon-nas-config-mode-invalid", "config-preflight")
            mode_value = mode
        else:
            mode_value = int(mode, 8)
        recursive = app.get("recursive", False)
        include_group = app.get("includeIncludedPermissions", False)
        if type(recursive) is not bool or type(include_group) is not bool:
            raise Refusal("agathodaimon-nas-config-permission-invalid", "config-preflight")
        if include_group and included_groups:
            gid, group_name = _resolve_group(included_groups[0])
        paths = app.get("paths")
        if not isinstance(paths, list) or not paths:
            raise Refusal("agathodaimon-nas-config-paths-invalid", "config-preflight")
        mapped: list[str] = []
        for configured in paths:
            if not isinstance(configured, str) or not configured or "\x00" in configured or configured.startswith("//"):
                raise Refusal("agathodaimon-nas-config-path-invalid", "config-preflight")
            if configured.startswith("/"):
                if posixpath.normpath(configured) != configured or any(p in {".", ".."} for p in configured.split("/")):
                    raise Refusal("agathodaimon-nas-config-path-invalid", "config-preflight")
                if configured == base:
                    relative = ""
                elif configured.startswith(base.rstrip("/") + "/"):
                    relative = configured[len(base.rstrip("/")) + 1:]
                else:
                    raise Refusal("agathodaimon-nas-config-path-outside-base", "config-preflight")
            else:
                parts = configured.split("/")
                if any(p in {"", ".", ".."} for p in parts):
                    raise Refusal("agathodaimon-nas-config-path-invalid", "config-preflight")
                relative = configured
            if relative and (posixpath.normpath(relative) != relative or any(p in {"", ".", ".."} for p in relative.split("/"))):
                raise Refusal("agathodaimon-nas-config-path-invalid", "config-preflight")
            target = posixpath.join(mountpoint, relative) if relative else mountpoint
            if target != mountpoint and not target.startswith(mountpoint + "/"):
                raise Refusal("agathodaimon-nas-config-path-outside-mount", "config-preflight")
            mapped.append(target)
        compiled.append({"application": app_name, "uid": uid, "user": user_name, "gid": gid,
                         "group": group_name, "mode": mode_value, "recursive": recursive, "paths": mapped})
    return {"basePath": base, "applications": compiled, "includedGroups": [str(g) for g in included_groups]}


def _resolve_user(value: Any) -> tuple[int, str]:
    if not isinstance(value, str) or not _SAFE_NAME.fullmatch(value):
        raise Refusal("agathodaimon-nas-config-user-invalid", "config-preflight")
    try:
        entry = pwd.getpwnam(value)
    except KeyError:
        raise Refusal("agathodaimon-nas-config-user-unknown", "config-preflight")
    return entry.pw_uid, entry.pw_name


def _resolve_group(value: Any) -> tuple[int, str]:
    if not isinstance(value, str) or not _SAFE_NAME.fullmatch(value):
        raise Refusal("agathodaimon-nas-config-group-invalid", "config-preflight")
    try:
        entry = grp.getgrnam(value)
    except KeyError:
        raise Refusal("agathodaimon-nas-config-group-unknown", "config-preflight")
    return entry.gr_gid, entry.gr_name


def _config_source(coordinate: str) -> str:
    # Preserve the logical source in receipts. The no-follow reader maps it
    # onto scratch using NAS's existing traversal and refusal rules.
    return "/" + appliance_runtime_path(coordinate).relative_to(runtime_root()).as_posix()


def _load_config(receipt: dict[str, Any], mountpoint: str, role: str = "primary") -> dict[str, Any]:
    last_missing = False
    for coordinate in ("config", "factory"):
        path = _config_source(coordinate)
        try:
            raw, _metadata = _read_regular_nofollow(path)
        except FileNotFoundError:
            last_missing = True
            continue
        except (OSError, UnicodeError):
            _record(receipt, "config-preflight", False, source=path, observed="unreadable")
            raise Refusal("agathodaimon-nas-config-unreadable", "config-preflight")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            _record(receipt, "config-preflight", False, source=path, observed="malformed")
            raise Refusal("agathodaimon-nas-config-invalid", "config-preflight")
        global_ = value.get("global") if isinstance(value, dict) else value
        permissions = global_.get("permissions") if isinstance(global_, dict) else global_
        nas = permissions.get("nas") if isinstance(permissions, dict) else permissions
        if role == "backup" and isinstance(value, dict) and nas is None:
            config = {"basePath": mountpoint, "applications": [], "includedGroups": []}
        else:
            config = _parse_config(value, mountpoint)
        _record(receipt, "config-preflight", True, source=path, applicationCount=len(config["applications"]))
        return config
    _record(receipt, "config-preflight", False, observed="absent")
    raise Refusal("agathodaimon-nas-config-absent", "config-preflight")


def _request(value: Any) -> dict[str, Any]:
    if not all(hasattr(value, field) for field in ("value", "payload", "envelope")):
        raise Refusal("agathodaimon-nas-request-invalid", "request")
    raw = value.value
    if not isinstance(raw, dict):
        raise Refusal("agathodaimon-nas-request-invalid", "request")
    payload = value.payload
    original_payload = raw.get("payload") if value.envelope else raw
    if (not isinstance(payload, dict) or not isinstance(original_payload, dict)
            or not {"device", "role"}.issubset(original_payload)):
        raise Refusal("agathodaimon-nas-request-invalid", "request")
    device, role = payload.get("device"), payload.get("role")
    if not isinstance(device, str) or not _SAFE_DEVICE.fullmatch(device) or device in {"/dev/.", "/dev/.."}:
        raise Refusal("agathodaimon-nas-device-invalid", "request")
    if not isinstance(role, str) or role not in ROLE:
        raise Refusal("agathodaimon-nas-role-invalid", "request")
    flash = payload.get("flash", False)
    if not isinstance(flash, bool):
        raise Refusal("agathodaimon-nas-request-invalid", "request")
    return {"device": device, "role": role, "flash": flash}


def _read_envelope_text(raw: str):
    previous_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(raw)
        return read_envelope(known_fields=("device", "role"))
    finally:
        sys.stdin = previous_stdin


def _envelope_refusal(error: EnvelopeError) -> Refusal:
    message = str(error)
    if "foreign envelope schema" in message:
        return Refusal("agathodaimon-nas-envelope-schema-foreign", "request-envelope")
    if "missing envelope kernel keys" in message:
        return Refusal("agathodaimon-nas-envelope-kernel-missing", "request-envelope")
    return Refusal("agathodaimon-nas-envelope-invalid", "request-envelope")
