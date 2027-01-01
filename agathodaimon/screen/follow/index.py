"""Run one owner-Sway screen-supervisor reconciliation pass."""
from __future__ import annotations

import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    from agathodaimon._envelope import EnvelopeError, attach, read
    from agathodaimon._nidus.path import appliance_runtime_path
    from agathodaimon._nidus.unit import systemctl
    from agathodaimon._nidus.write import atomic_replace_at
    from agathodaimon.lib.owner_session import ScreenSupervisor, desktop_tool_command, select_backend, sway_argv
finally:
    sys.dont_write_bytecode = _write_bytecode

DRM_ROOT = Path("/sys/class/drm")
HDMI_CONNECTOR = re.compile(r"^card[0-9]+-(HDMI-[A-Za-z0-9-]+)$")
OUTPUT_SUBSCRIPTION = '["output"]'
SUNSHINE_MARKER = "caduceus-screen-follow-sunshine-output"
SUNSHINE_UNIT = "sunshine@screen.service"


from agathodaimon._nidus.receipt_fields import nullable_signal
def _receipt(signal="none", *, observed=None, could_change_to=None, attempt=None,
             final_receipt=None, outputs_after=None, mutation_performed=False):
    ok = signal == "none"
    return {
        "ok": ok,
        "first_missing_signal": nullable_signal(signal),
        "mutation_performed": mutation_performed,
        "observed": observed or {"connector": None, "sway": None},
        "could_change_to": could_change_to,
        "attempt": attempt or {"attempted": False, "commands": []},
        "final_receipt": final_receipt or {
            "ok": ok,
            "first_missing_signal": nullable_signal(signal),
            "mutation_performed": mutation_performed,
        },
        "outputs_after": outputs_after,
    }


def _profile_follower():
    try:
        value = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
    except OSError:
        return "none", "unavailable", "appliance-profile-unreadable"
    except (UnicodeError, ValueError):
        return "none", "invalid", "appliance-profile-invalid"
    if not isinstance(value, dict):
        return "none", "invalid", "appliance-profile-invalid"
    profile = value.get("profile")
    if not isinstance(profile, str) or not profile:
        return "none", "missing", "appliance-profile-missing"
    if profile == "homesi":
        return "sunshine", "homesi", None
    return "none", "other", None


def _read_hdmi_connectors():
    if not DRM_ROOT.is_dir():
        return {"ok": False, "connectors": [], "connected": []}, "hdmi-sysfs-unavailable"
    try:
        entries = list(DRM_ROOT.glob("card*-HDMI-*"))
        entries.sort(key=lambda path: path.name)
    except OSError:
        return {"ok": False, "connectors": [], "connected": []}, "hdmi-sysfs-unavailable"

    if not entries:
        return {"ok": False, "connectors": [], "connected": []}, "hdmi-connector-not-found"
    connectors = []
    for entry in entries:
        match = HDMI_CONNECTOR.fullmatch(entry.name)
        if match is None:
            continue
        try:
            status = (entry / "status").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            connectors.append({"name": match.group(1), "status": None})
            return {
                "ok": False,
                "connectors": connectors,
                "connected": sorted(item["name"] for item in connectors if item["status"] == "connected"),
            }, "hdmi-sysfs-status-unavailable"
        if status not in {"connected", "disconnected"}:
            connectors.append({"name": match.group(1), "status": status})
            return {
                "ok": False,
                "connectors": connectors,
                "connected": sorted(item["name"] for item in connectors if item["status"] == "connected"),
            }, "hdmi-sysfs-status-invalid"
        connectors.append({"name": match.group(1), "status": status})
    return {
        "ok": True,
        "connectors": connectors,
        "connected": sorted({item["name"] for item in connectors if item["status"] == "connected"}),
    }, None


def _observe_sway(supervisor):
    try:
        outputs = supervisor.get_outputs()
        physical = supervisor.physical_outputs(outputs)
    except (OSError, RuntimeError, ValueError, TypeError, subprocess.SubprocessError) as error:
        return {"ok": False, "outputs": None, "physical_outputs": None}, (
            "sway-output-observation-failed:" + type(error).__name__
        )
    return {
        "ok": True,
        "outputs": outputs,
        "physical_outputs": physical,
        "hdmi_outputs": sorted(
            item["name"] for item in physical
            if isinstance(item.get("name"), str) and item["name"].startswith("HDMI-")
        ),
    }, None


def _signals_mismatch(connector, sway):
    if not connector.get("ok") or not sway.get("ok"):
        return None
    return set(connector.get("connected", [])) != set(sway.get("hdmi_outputs", []))


def _target(supervisor, sway):
    if not sway.get("ok"):
        return None
    physical = supervisor.physical_outputs(sway["outputs"])
    if physical:
        return physical[0]["name"]
    return supervisor.preferred_virtual_output(sway["outputs"]) or supervisor.VIRTUAL_OUTPUT


def _argv_strings(argv):
    if isinstance(argv, (str, bytes, os.PathLike)):
        return [os.fsdecode(argv)]
    try:
        return [os.fsdecode(part) if isinstance(part, (bytes, os.PathLike)) else str(part) for part in argv]
    except TypeError:
        return [str(argv)]


def _is_mutation_command(argv, is_sway):
    if is_sway:
        command = argv[1].lstrip() if len(argv) > 1 else ""
        first = command.split(None, 1)[0] if command else ""
        return first in {"output", "workspace", "move", "focus", "create_output"}
    if argv and Path(argv[0]).name == "systemctl":
        return any(item in {"restart", "start", "stop", "enable", "disable"} for item in argv[1:])
    return False


def _supervisor_runner(socket, commands, capture):
    real_run = subprocess.run

    def wrapped_run(argv, *args, **kwargs):
        requested = _argv_strings(argv)
        is_sway = bool(requested and Path(requested[0]).name == "swaymsg")
        actual = argv
        if is_sway:
            actual, _runtime, _uid = sway_argv(socket, requested[1:])
        elif requested and Path(requested[0]).name == "systemctl":
            actual, environment = desktop_tool_command(["pactl"])
            actual = [*actual[:-1], *requested]
            if environment is not None:
                kwargs["env"] = environment
        actual_strings = _argv_strings(actual)
        entry = {
            "argv": actual_strings,
            "requested_argv": requested,
            "mutation": _is_mutation_command(requested, is_sway),
        }
        try:
            result = real_run(actual, *args, **kwargs)
        except Exception as error:
            entry["ok"] = False
            entry["returncode"] = getattr(error, "returncode", None)
            entry["error"] = type(error).__name__
            if capture[0]:
                commands.append(entry)
            raise
        entry["ok"] = result.returncode == 0
        entry["returncode"] = result.returncode
        if capture[0]:
            commands.append(entry)
        return result

    return wrapped_run


def _open_sunshine_runtime(runtime, uid):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(runtime, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise ValueError("sunshine-runtime-directory-unsafe")
        return fd, info.st_gid
    except Exception:
        os.close(fd)
        raise


def _read_sunshine_marker(runtime_fd, uid):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(SUNSHINE_MARKER, flags, dir_fd=runtime_fd)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (uid, 0):
            raise ValueError("sunshine-marker-unsafe")
        chunks = []
        size = 0
        while size <= 4096:
            chunk = os.read(fd, 4097 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > 4096:
            raise ValueError("sunshine-marker-too-large")
        data = b"".join(chunks)
        return data.decode("utf-8")
    finally:
        os.close(fd)


def _write_sunshine_marker(runtime_fd, uid, gid, target):
    atomic_replace_at(
        runtime_fd, SUNSHINE_MARKER, (target + "\n").encode("utf-8"),
        0o600, (uid, gid), prefix=f".{SUNSHINE_MARKER}.",
    )


def _wait_for_output_event(socket):
    argv, _runtime, _uid = sway_argv(
        socket, ["-m", "-t", "subscribe", OUTPUT_SUBSCRIPTION]
    )
    result = {
        "attempted": True,
        "argv": _argv_strings(argv),
        "event_received": False,
        "timed_out": False,
        "signal": None,
    }
    process = None
    try:
        started = time.monotonic()
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        if process.stdout is None:
            result["signal"] = "sway-output-subscription-no-stdout"
        else:
            remaining = max(0.0, 5.0 - (time.monotonic() - started))
            readable, _, _ = select.select([process.stdout], [], [], remaining)
            if readable:
                line = os.read(process.stdout.fileno(), 4096)
                result["event_received"] = bool(line)
                if not line:
                    result["signal"] = "sway-output-subscription-ended"
            else:
                result["timed_out"] = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result["signal"] = "sway-output-subscription-failed:" + type(error).__name__
    finally:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                result["signal"] = result["signal"] or "sway-output-subscription-stop-timeout"
            if process.stdout is not None:
                process.stdout.close()
    return result


def _configured_environment(socket, runtime, follower):
    names = ("SWAYSOCK", "XDG_RUNTIME_DIR", "SCREEN_SUPERVISOR_FOLLOWER")
    prior = {name: os.environ.get(name) for name in names}
    os.environ["SWAYSOCK"] = socket
    os.environ["XDG_RUNTIME_DIR"] = runtime
    os.environ["SCREEN_SUPERVISOR_FOLLOWER"] = follower
    return prior


def _restore_environment(prior):
    for name, value in prior.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def _add_signal(signals, signal):
    if isinstance(signal, str) and signal and signal not in signals:
        signals.append(signal)


def _run(dry_run):
    selected = select_backend()
    if not isinstance(selected, dict) or selected.get("kind") != "sway":
        return _receipt("sway-session-unavailable")
    socket = selected.get("socket")
    if not isinstance(socket, str) or not socket:
        return _receipt("sway-socket-unavailable")
    try:
        _argv, runtime, owner_uid = sway_argv(socket, [])
    except (OSError, KeyError, TypeError, ValueError) as error:
        return _receipt("sway-owner-environment-unavailable:" + type(error).__name__)
    if not isinstance(runtime, str) or not runtime:
        return _receipt("sway-owner-runtime-unavailable")

    follower, profile_state, profile_signal = _profile_follower()
    if profile_signal:
        return _receipt(profile_signal, observed={"connector": None, "sway": None, "profile": profile_state})
    # A one-shot caller handles Sunshine after output readback; the legacy
    # supervisor keeps its own follower behavior unchanged.
    prior_environment = _configured_environment(socket, runtime, "none" if follower == "sunshine" else follower)
    signals = []
    _add_signal(signals, profile_signal)
    runtime_fd = None
    try:
        commands = []
        capture = [False]
        runner = _supervisor_runner(socket, commands, capture)
        try:
            supervisor = ScreenSupervisor(run=runner)
        except (OSError, ImportError, ValueError) as error:
            _add_signal(signals, "screen-supervisor-load-failed:" + type(error).__name__)
            signal = signals[0] if signals else "screen-supervisor-load-failed"
            return _receipt(
                signal,
                observed={"connector": None, "sway": None, "profile": profile_state},
                could_change_to={"follower": follower},
            )

        connector_before, connector_signal = _read_hdmi_connectors()
        sway_before, sway_signal = _observe_sway(supervisor)
        _add_signal(signals, connector_signal)
        _add_signal(signals, sway_signal)
        observed = {
            "connector": connector_before,
            "sway": sway_before,
            "profile": profile_state,
        }
        initial_target = _target(supervisor, sway_before)
        could_change_to = {"target": initial_target, "follower": follower}

        if not connector_before.get("ok") or not sway_before.get("ok"):
            signal = signals[0] if signals else "screen-observation-unavailable"
            return _receipt(
                signal,
                observed=observed,
                could_change_to=could_change_to,
                final_receipt={"ok": False, "first_missing_signal": nullable_signal(signal), "mutation_performed": False},
            )

        initial_mismatch = _signals_mismatch(connector_before, sway_before)
        if dry_run:
            signal = signals[0] if signals else "none"
            return _receipt(
                signal,
                observed=observed,
                could_change_to={**could_change_to, "hdmi_matches_sway": not initial_mismatch},
                attempt={"attempted": False, "dry_run": True, "commands": []},
                final_receipt={
                    "ok": signal == "none",
                    "first_missing_signal": nullable_signal(signal),
                    "mutation_performed": False,
                    "dry_run": True,
                    "target": initial_target,
                },
                outputs_after=sway_before["outputs"],
            )

        wait = {"attempted": False, "event_received": False, "timed_out": False, "signal": None}
        current_connector = connector_before
        current_sway = sway_before
        if initial_mismatch:
            wait = _wait_for_output_event(socket)
            connector_after_wait, connector_wait_signal = _read_hdmi_connectors()
            sway_after_wait, sway_wait_signal = _observe_sway(supervisor)
            _add_signal(signals, wait.get("signal"))
            _add_signal(signals, connector_wait_signal)
            _add_signal(signals, sway_wait_signal)
            if connector_after_wait.get("ok"):
                current_connector = connector_after_wait
            if sway_after_wait.get("ok"):
                current_sway = sway_after_wait
            observed["after_wait"] = {
                "connector": connector_after_wait,
                "sway": sway_after_wait,
            }
            if not connector_after_wait.get("ok") or not sway_after_wait.get("ok") or _signals_mismatch(current_connector, current_sway):
                _add_signal(signals, "hdmi-sway-outputs-mismatch-after-subscription")
                signal = signals[0]
                return _receipt(
                    signal, observed=observed, could_change_to=could_change_to,
                    attempt={"attempted": False, "commands": [], "output_subscription": wait},
                    final_receipt={"ok": False, "first_missing_signal": nullable_signal(signal), "mutation_performed": False},
                    outputs_after=current_sway.get("outputs"),
                )
            could_change_to = {
                "target": _target(supervisor, current_sway),
                "follower": follower,
            }

        active_before = supervisor.active_names(current_sway["outputs"])
        recorded_marker = None
        sunshine_active = False
        if follower == "sunshine":
            try:
                runtime_fd, runtime_gid = _open_sunshine_runtime(runtime, owner_uid)
                recorded_marker = _read_sunshine_marker(runtime_fd, owner_uid)
            except (OSError, UnicodeError, ValueError) as error:
                signal = "sunshine-marker-read-failed:" + type(error).__name__
                return _receipt(signal, observed=observed, could_change_to=could_change_to,
                                attempt={"attempted": False, "commands": commands, "output_subscription": wait},
                                outputs_after=current_sway["outputs"])
            try:
                capture[0] = True
                status = systemctl(
                    "--user", "is-active", SUNSHINE_UNIT,
                    runner=lambda argv: runner(argv, check=False, capture_output=True, text=True, timeout=15),
                )
                status_text = status.stdout.strip()
                if not status_text:
                    raise ValueError("sunshine-status-unavailable")
                sunshine_active = status.returncode == 0 and status_text == "active"
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                signal = "sunshine-status-failed:" + type(error).__name__
                return _receipt(signal, observed=observed, could_change_to=could_change_to,
                                attempt={"attempted": False, "commands": commands, "output_subscription": wait},
                                outputs_after=current_sway["outputs"])
            finally:
                capture[0] = False

        reported_errors = []

        supervisor.error_sink = reported_errors.append
        reconcile_error = None
        try:
            capture[0] = True
            supervisor.reconcile()
        except Exception as error:
            reconcile_error = "screen-reconcile-failed:" + type(error).__name__
        finally:
            capture[0] = False

        sway_after, sway_after_signal = _observe_sway(supervisor)
        outputs_after = sway_after.get("outputs") if sway_after.get("ok") else None
        connector_after, connector_after_signal = _read_hdmi_connectors()

        target_after = (
            supervisor.selected_physical_output or supervisor.selected_virtual_output or supervisor.VIRTUAL_OUTPUT
        )
        if outputs_after is not None:
            headless_after = set(supervisor.headless_names(outputs_after))
            if supervisor.selected_physical_output is not None and headless_after:
                _add_signal(signals, "headless-output-remained-after-reconcile")

        _add_signal(signals, reconcile_error)
        _add_signal(signals, sway_after_signal)
        _add_signal(signals, connector_after_signal)
        for message in reported_errors:
            _add_signal(signals, "supervisor-error:" + message)

        if outputs_after is not None:
            active = supervisor.active_names(outputs_after)
            if target_after not in active:
                _add_signal(signals, "target-output-not-active-after-reconcile")
            physical_after = {item["name"] for item in supervisor.physical_outputs(outputs_after)}
            if supervisor.selected_physical_output is not None:
                if physical_after != {target_after}:
                    _add_signal(signals, "physical-output-set-mismatch-after-reconcile")
            else:
                if physical_after:
                    _add_signal(signals, "unexpected-physical-output-after-reconcile")
                if (active & headless_after) != {target_after}:
                    _add_signal(signals, "headless-output-set-mismatch-after-reconcile")

        if follower == "sunshine" and not signals and outputs_after is not None:
            recorded_output = recorded_marker.strip() if recorded_marker is not None else None
            outputs_changed = active_before != supervisor.active_names(outputs_after)
            if not sunshine_active or outputs_changed or (recorded_output is not None and recorded_output != target_after):
                try:
                    capture[0] = True
                    systemctl(
                        "--user", "restart", SUNSHINE_UNIT,
                        runner=lambda argv: runner(argv, check=True, capture_output=True, text=True, timeout=15),
                    )
                except (OSError, subprocess.SubprocessError) as error:
                    _add_signal(signals, "sunshine-restart-failed:" + type(error).__name__)
                finally:
                    capture[0] = False
            if not signals:
                try:
                    _write_sunshine_marker(runtime_fd, owner_uid, runtime_gid, target_after)
                except (OSError, UnicodeError, ValueError) as error:
                    _add_signal(signals, "sunshine-marker-write-failed:" + type(error).__name__)

        mutation_performed = any(
            command.get("mutation") and command.get("returncode") is not None
            for command in commands
        )
        signal = signals[0] if signals else "none"
        ok = signal == "none" and outputs_after is not None
        final_receipt = {
            "ok": ok,
            "first_missing_signal": nullable_signal(signal),
            "mutation_performed": mutation_performed,
            "target": target_after,
            "supervisor_errors": reported_errors,
            "connector_after": connector_after,
        }
        attempt = {
            "attempted": True,
            "step": "reconcile",
            "commands": commands,
            "output_subscription": wait,
        }
        return _receipt(
            signal,
            observed=observed,
            could_change_to=could_change_to,
            attempt=attempt,
            final_receipt=final_receipt,
            outputs_after=outputs_after,
            mutation_performed=mutation_performed,
        )
    finally:
        try:
            if runtime_fd is not None:
                os.close(runtime_fd)
        finally:
            _restore_environment(prior_environment)


def main(argv=None):
    request = None
    try:
        request = read(known_fields=("dry-run",))
        dry_run = request.payload.get("dry-run", False)
        if not isinstance(dry_run, bool):
            result = _receipt("dry-run-invalid")
        else:
            result = _run(dry_run)
        result = attach(result, request)
    except (EnvelopeError, ValueError, OSError, TypeError) as error:
        result = _receipt("screen-follow-request-failed:" + type(error).__name__)
        if request is not None:
            result = attach(result, request)
    except Exception as error:
        result = _receipt("screen-follow-failed:" + type(error).__name__)
        if request is not None:
            result = attach(result, request)
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
