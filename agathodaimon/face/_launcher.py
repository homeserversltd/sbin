"""Application launch, cache refresh, and redacted launcher diagnostics."""
from __future__ import annotations

import os
import re
import stat
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from agathodaimon._nidus.privilege import SETPRIV
from agathodaimon.face._session import (
    DEFAULT_OWNER_HOME, FaceError, _absolute_home, _carry_presentation_environment, _owner,
    _owner_utility, _require_string, owner_home, owner_run, owner_session_environment, owner_spawn,
)
from agathodaimon._nidus.receipt_fields import nullable_signal


DEFAULT_CACHE_STATE = "Different"
_DESKTOP_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.desktop")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|access[_-]?key|credential|pin)\b"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_BEARER_VALUE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_BASIC_VALUE = re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]+")
_URL_USERINFO = re.compile(r"(?i)(https?://)[^\s/@]+@")


def launcher_cache_directory(home: Path | None = None) -> Path:
    override = os.environ.get("CADUCEUS_LAUNCHER_CACHE_DIR")
    if override is not None:
        return _absolute_home(override)
    return (home or owner_home()) / ".cache"


def launch(payload: dict[str, Any]) -> Mapping[str, Any]:
    desktop_id = payload.get("desktop_id")
    menu = payload.get("menu")
    default = payload.get("default")
    if default is not None:
        if (desktop_id is not None or menu is not None or not isinstance(default, str)
                or default not in {"file_manager", "terminal", "text_editor"}):
            raise FaceError("face-launch-default-invalid")

        from agathodaimon.settings import _programs

        try:
            desktop_id = _programs.read_programs()["rows"][default]["value"]
        except (_programs.ProbeError, KeyError, TypeError) as exc:
            raise FaceError("face-launch-default-unresolved") from exc
        if not isinstance(desktop_id, str) or not _DESKTOP_ID.fullmatch(desktop_id):
            raise FaceError("face-launch-default-unresolved")
    if desktop_id is not None:
        if menu is not None or not isinstance(desktop_id, str) or not _DESKTOP_ID.fullmatch(desktop_id):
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
        "ok": True, "first_missing_signal": None, "launched": True,
        "detached": True, "launcher": launcher, "pid": process.pid,
        "early_exit": exit_code, "socket_source": socket_source,
        "presentation_keys": carried,
    }
    if default is not None:
        result["resolved_desktop_id"] = desktop_id
    if launcher == "wofi":
        account = _owner()
        # setpriv execs in place. Only the runuser fallback adds a supervisor
        # whose direct child owns the PID Sway identifies.
        wofi_pid = process.pid
        if os.geteuid() != account.pw_uid and process.args[0] != SETPRIV:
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
            "ok": not errors, "first_missing_signal": nullable_signal(errors[0] if errors else "none"),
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
        "ok": first_failure is None, "first_missing_signal": nullable_signal(first_failure or "none"),
        "action": "apply", "target": {"home": str(home), "cache_directory": str(cache_directory)},
        "changed": before.get("state") != final.get("state"),
        "observed": before, "could_change": {"state": "Empty", "path": str(cache_directory)},
        "attempt": {"attempted": True, "exit": refresh["exit"], "steps": refresh["steps"]},
        "final": {**final, "converged": converged},
    }
