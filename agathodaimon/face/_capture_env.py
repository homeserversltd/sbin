"""Desktop session and environment discovery for capture and window observation."""
from __future__ import annotations

import os
import pwd
import shutil
import socket
import stat
from pathlib import Path
from typing import Sequence

from agathodaimon.face._session import (
    FaceError, OWNER_USER, _is_live_owned_socket, _owner, _owner_systemctl, _runtime_dir,
    _runtime_socket_candidates, _socket_path,
)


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
