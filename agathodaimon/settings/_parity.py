"""Keyboard, region and power settings exposed through the staff crossing."""
from __future__ import annotations

import grp
import json
import math
import os
import pwd
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from agathodaimon._nidus.refusal import named_signal
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.write import WriteError, write
from agathodaimon.lib.owner_session import FaceError, owner_run, owner_session_environment, owner_spawn
from agathodaimon.settings import _options, _shared, _sway_overrides
from agathodaimon.settings.display import backends
from agathodaimon.settings.energy import _hardware, screen_idle
from agathodaimon.settings._sway import _sway_reload
from agathodaimon._nidus.receipt_fields import nullable_signal


def _command(argv: list[str], receipt: _shared.Receipt | None = None) -> tuple[bool, str]:
    ok, output, result = _shared.command(argv)
    if receipt is not None:
        receipt.commands.append({"argv": argv, "returncode": result.returncode})
    return ok, output


def _etc() -> Path:
    return Path(os.environ.get("CADUCEUS_SETTINGS_ETC", "/etc"))


def _keyboard_path() -> Path:
    return _sway_overrides.path()


_CAPS_LOCK_TO_XKB = {"default": "", "escape": "caps:escape", "swapescape": "caps:swapescape",
                     "ctrl": "ctrl:nocaps", "swapctrl": "ctrl:swapcaps", "disabled": "caps:none"}
_XKB_TO_CAPS_LOCK = {value: key for key, value in _CAPS_LOCK_TO_XKB.items()}


def _keyboard_values() -> dict[str, Any]:
    values: dict[str, Any] = {key: None for key in _shared.FIELDS["keyboard"]}
    options_observed = False
    paths = [_shared.home() / ".config/sway/conf.d/input.conf", _keyboard_path()]
    for path in paths:
        for line in _shared.ini_read(path):
            match = re.match(r'^\s*(?:input\s+type:keyboard\s+)?(xkb_layout|xkb_variant|xkb_options|repeat_rate|repeat_delay)\s+("[\w,:.\-]*"|[\w,:.\-]+)\s*(?:#.*)?$', line)
            if not match:
                continue
            name = {"xkb_layout": "keyboard_layout", "xkb_variant": "keyboard_variant",
                    "xkb_options": "caps_lock_behavior"}.get(match.group(1), match.group(1))
            value = match.group(2).strip('"')
            if name == "caps_lock_behavior":
                options_observed = True
                values[name] = _XKB_TO_CAPS_LOCK.get(value)
            else:
                values[name] = int(value) if name in ("repeat_rate", "repeat_delay") and value.isdigit() else value
    selected = backends.select_backend()
    if selected:
        socket = str(selected["socket"])
        argv, runtime, _ = backends._sway_argv(socket, ["-t", "get_inputs"])
        result = backends._bounded_command(argv, runtime=runtime, socket_path=socket)
        try:
            devices = json.loads(result.get("stdout", "")) if result.get("ok") else []
            keyboards = [item for item in devices if isinstance(item, dict) and item.get("type") == "keyboard"]
            for key in ("repeat_rate", "repeat_delay"):
                seen = [item.get(key) for item in keyboards if isinstance(item.get(key), int) and not isinstance(item.get(key), bool)]
                if seen and all(item == seen[0] for item in seen): values[key] = seen[0]
        except (TypeError, ValueError):
            pass
    if selected or values["keyboard_layout"] is not None:
        if values["keyboard_variant"] is None: values["keyboard_variant"] = ""
        if not options_observed: values["caps_lock_behavior"] = "default"
    return values


def _region_values() -> dict[str, Any]:
    values: dict[str, Any] = {"locale": None, "measurement_units": None}
    assignments: dict[str, str] = {}
    for line in _shared.ini_read(_etc() / "locale.conf"):
        match = re.match(r"^\s*(LANG|LC_MEASUREMENT)\s*=\s*(.*?)\s*$", line)
        if not match:
            continue
        try:
            parsed = shlex.split(match.group(2), comments=True)
        except ValueError:
            continue
        if len(parsed) == 1:
            assignments[match.group(1)] = parsed[0]
    values["locale"] = assignments.get("LANG")
    measurement = assignments.get("LC_MEASUREMENT") or assignments.get("LANG")
    if measurement and re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", measurement):
        try:
            environment = os.environ.copy()
            environment["LC_ALL"] = measurement
            result = nidus_run(["locale", "-k", "LC_MEASUREMENT"], timeout=3, env=environment)
            match = re.search(r"^measurement=([12])$", result.stdout, re.MULTILINE)
            if result.returncode == 0 and not result.stderr and match:
                values["measurement_units"] = "metric" if match.group(1) == "1" else "imperial"
        except (OSError, subprocess.SubprocessError):
            pass
    return values


_POWER_BUTTON_ACTIONS = {"poweroff", "suspend", "ignore"}


def _logind_action(key: str) -> str | None:
    if _etc() == Path("/etc"):
        ok, out = _command(["busctl", "--system", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", key])
        if ok:
            try:
                items = shlex.split(out)
                if len(items) == 2 and items[0] == "s" and re.fullmatch(r"[a-z][a-z0-9-]*", items[1]):
                    return items[1]
            except ValueError:
                pass
        return None
    value = None
    systemd = _etc() / "systemd"
    for path in [systemd / "logind.conf", *sorted((systemd / "logind.conf.d").glob("*.conf"))]:
        active = False
        for line in _shared.ini_read(path):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                active = stripped == "[Login]"
            if active:
                match = re.fullmatch(rf"{key}\s*=\s*([a-z][a-z0-9-]*)\s*(?:#.*)?", stripped)
                if match:
                    value = match.group(1)
    return value


def _screen_environment() -> dict[str, str] | None:
    try:
        environment, _ = owner_session_environment(
            home=_shared.home(), require_sway=True, require_wayland=True,
            prefer_direct_keys=("SWAYSOCK", "WAYLAND_DISPLAY"),
        )
    except FaceError:
        return None
    return environment


def read_energy() -> dict[str, Any]:
    readonly: dict[str, str] = {}
    screen_off = sleep_sec = None
    if _screen_environment() is not None:
        try:
            screen_off, sleep_sec = screen_idle.read_config(_shared.home())
        except ValueError:
            pass
    else:
        readonly["screen_off_seconds"] = _shared.SWAY_SESSION_UNAVAILABLE
        readonly["sleep_seconds"] = _shared.SWAY_SESSION_UNAVAILABLE
        if backends._owner_processes("hypridle"):
            screen_off = _hardware.hypridle_screen_off(_shared.home())
    power_key = _logind_action("HandlePowerKey")
    values: dict[str, Any] = {"screen_off_seconds": screen_off, "sleep_seconds": sleep_sec,
                              "power_button_action": power_key if power_key in _POWER_BUTTON_ACTIONS else None}
    battery = _hardware.battery_values()
    if battery:
        values.update(battery)
        readonly.update(dict.fromkeys(_hardware.SYSTEM_FIELDS, "system-owned"))
        if _hardware.lid_switch():
            values["lid_action"] = _logind_action("HandleLidSwitch")
    conservation_mode = _hardware.conservation_mode()
    if conservation_mode is not None:
        values["charge_limit"] = _hardware.charge_limit(conservation_mode)
    result: dict[str, Any] = {"values": values}
    profile, choices = _options.power_profiles()
    options = {}
    if profile is not None:
        values["power_profile"] = profile
        options["power_profile"] = choices
    if "lid_action" in values:
        lid_choices = _options.lid_actions()
        if lid_choices:
            options["lid_action"] = lid_choices
    if options:
        result["options"] = options
    if readonly:
        result["readonly"] = readonly
    return result


def get_values(kind: str) -> dict[str, Any]:
    if kind == "energy":
        return read_energy()["values"]
    return {"keyboard": _keyboard_values, "region": _region_values}[kind]()




def _set_keyboard(field: str, value: Any, receipt: _shared.Receipt) -> None:
    if field == "keyboard_layout":
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_,.-]{1,128}", value):
            raise ValueError("invalid:keyboard_layout")
        text, key = value, "xkb_layout"
    elif field == "keyboard_variant":
        if not isinstance(value, str) or not re.fullmatch(r"^$|^[A-Za-z0-9_,.-]{1,128}$", value):
            raise ValueError("invalid:keyboard_variant")
        text, key = value or '""', "xkb_variant"
    elif field == "caps_lock_behavior":
        if not isinstance(value, str) or value not in _CAPS_LOCK_TO_XKB:
            raise ValueError("invalid:caps_lock_behavior")
        text, key = _CAPS_LOCK_TO_XKB[value] or '""', "xkb_options"
    else:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10000:
            raise ValueError(f"invalid:{field}")
        text, key = str(value), field
    if not backends.select_backend() and os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") != "1":
        raise ValueError("sway-session-unavailable")
    begin = f"# settings-keyboard-{key}-begin\n"
    end = f"# settings-keyboard-{key}-end\n"
    blocks = [(begin, end, [f"input type:keyboard {key} {text}\n"])]
    if field == "keyboard_layout":
        variant = None
        keyboard_block = False
        for line in _shared.ini_read(_keyboard_path()):
            try:
                parts = shlex.split(line, comments=True)
            except ValueError:
                continue
            if parts == ["input", "type:keyboard", "{"]:
                keyboard_block = True
            elif parts == ["}"]:
                keyboard_block = False
            elif len(parts) == 4 and parts[:3] == ["input", "type:keyboard", "xkb_variant"]:
                variant = parts[3]
            elif keyboard_block and len(parts) == 2 and parts[0] == "xkb_variant":
                variant = parts[1]
        if variant and variant not in {row["value"] for row in _options._keyboard_variants(value)}:
            blocks.append(("# settings-keyboard-xkb_variant-begin\n", "# settings-keyboard-xkb_variant-end\n",
                           ['input type:keyboard xkb_variant ""\n']))
    _sway_overrides.replace_blocks(blocks, receipt, "keyboard-override-invalid")


def _scroll_factor(raw: Any) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        return None
    try:
        number = float(raw)
    except (ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _input_scalar(field: str, raw: Any) -> Any:
    if field in {"scroll_factor", "touchpad_scroll_factor"}:
        return _scroll_factor(raw)
    if field in {"left_handed", "disable_while_typing", "natural_scroll", "tap_to_click",
                 "middle_button_emulation", "touchpad_natural_scroll", "touchpad_middle_button_emulation",
                 "touchpad_left_handed", "tap_and_drag", "tap_drag_lock"}:
        if isinstance(raw, bool): return raw
        if raw in ("enabled", "disabled"): return raw == "enabled"
    elif field == "disable_on_external_mouse":
        if raw == "disabled_on_external_mouse": return True
        if raw == "enabled": return False
    elif field in {"pointer_speed", "touchpad_pointer_speed"}:
        try:
            if isinstance(raw, bool): return None
            value = float(raw)
            if -1 <= value <= 1: return value
        except (TypeError, ValueError):
            pass
    elif field in {"accel_profile", "touchpad_accel_profile"} and raw in ("flat", "adaptive"):
        return raw
    elif field in {"tap_button_map", "clickfinger_button_map"} and raw in ("lrm", "lmr"):
        return raw
    elif field == "click_method" and raw in ("button_areas", "clickfinger", "none"):
        return raw
    elif field == "scroll_method" and raw in ("two_finger", "edge", "none"):
        return raw
    return None


def _declared_input(lines: Iterable[str]) -> dict[tuple[str, str], Any]:
    keys = {"pointer_accel": "pointer_speed", "accel_profile": "accel_profile",
            "left_handed": "left_handed", "dwt": "disable_while_typing",
            "natural_scroll": "natural_scroll", "tap": "tap_to_click", "scroll_factor": "scroll_factor"}
    result: dict[tuple[str, str], Any] = {}
    active = None
    for line in lines:
        code = line.split("#", 1)[0].strip()
        opening = re.fullmatch(r"input\s+type:(pointer|touchpad)\s*\{\s*", code)
        if opening:
            active = opening.group(1)
            continue
        if code == "}":
            active = None
            continue
        inline = re.fullmatch(r"input\s+type:(pointer|touchpad)\s+(\w+)\s+(\S+)", code)
        item = re.fullmatch(r"(\w+)\s+(\S+)", code) if active else None
        if inline:
            kind, key, raw = inline.groups()
        elif item:
            kind, (key, raw) = active, item.groups()
        else:
            continue
        field = keys.get(key)
        value = _input_scalar(field, raw) if field else None
        if field is not None and isinstance(kind, str) and value is not None:
            result[(kind, field)] = value
    return result


def sway_input_values(selected: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str], dict[str, list[str]]]:
    values: dict[str, Any] = {key: None for key in _shared.FIELDS["input"]}
    sources = {key: "none" for key in values}
    devices: list[Any] = []
    socket = str(selected["socket"])
    argv, runtime, _ = backends._sway_argv(socket, ["-t", "get_inputs"])
    result = backends._bounded_command(argv, runtime=runtime, socket_path=socket)
    try:
        raw_devices = json.loads(result.get("stdout", "")) if result.get("ok") else []
        if isinstance(raw_devices, list): devices = raw_devices
    except (TypeError, ValueError):
        pass
    pointers = [d for d in devices if isinstance(d, dict) and d.get("type") == "pointer" and isinstance(d.get("libinput"), dict)]
    touchpads = [d for d in pointers if "tap" in d["libinput"]]
    mice = [d for d in pointers if "tap" not in d["libinput"]]
    names = {"mouse": list(dict.fromkeys(str(d["name"]) for d in mice if d.get("name"))),
             "touchpad": list(dict.fromkeys(str(d["name"]) for d in touchpads if d.get("name")))}
    mouse_fields = {"pointer_speed": "accel_speed", "accel_profile": "accel_profile", "left_handed": "left_handed",
                    "natural_scroll": "natural_scroll", "middle_button_emulation": "middle_emulation", "scroll_factor": None}
    touchpad_fields = {"tap_to_click": "tap", "touchpad_natural_scroll": "natural_scroll",
                       "touchpad_pointer_speed": "accel_speed", "touchpad_scroll_factor": None,
                       "touchpad_middle_button_emulation": "middle_emulation", "disable_while_typing": "dwt",
                       "touchpad_left_handed": "left_handed", "touchpad_accel_profile": "accel_profile",
                       "tap_and_drag": "tap_drag", "tap_drag_lock": "tap_drag_lock", "tap_button_map": "tap_button_map",
                       "click_method": "click_method", "clickfinger_button_map": "click_button_map",
                       "scroll_method": "scroll_method", "disable_on_external_mouse": "send_events"}
    for group, fields in ((mice, mouse_fields), (touchpads, touchpad_fields)):
        for field, key in fields.items():
            for device in group:
                raw = device.get("scroll_factor") if key is None else device["libinput"].get(key)
                value = _input_scalar(field, raw)
                if value is not None:
                    values[field], sources[field] = value, "device"
                    break
    if touchpads:
        for field in ("gesture_workspace_swipe", "gesture_app_launcher", "gesture_toggle_bar"):
            block = _sway_overrides.read_block(*_input_markers(field))
            values[field] = any(line.strip().startswith("bindgesture ") for line in (block or []))
            sources[field] = "override" if block is not None else "default"
    return values, sources, names


def sway_cursor_override() -> tuple[str, int] | None:
    begin, end = "# settings-appearance-cursor-begin\n", "# settings-appearance-cursor-end\n"
    lines = _sway_overrides.read_block(begin, end)
    if lines is None:
        return None
    for line in lines:
        try:
            parts = shlex.split(line, comments=True)
            if len(parts) == 5 and parts[:3] == ["seat", "*", "xcursor_theme"]:
                size = int(parts[4])
                if 8 <= size <= 256: return parts[3], size
        except ValueError:
            continue
    return None


def _sway_cursor(theme: str, size: int, receipt: _shared.Receipt) -> None:
    selected = backends.select_backend()
    if not selected: raise ValueError("sway-session-unavailable")
    sway_command(selected, f"seat * xcursor_theme {json.dumps(theme)} {size}", receipt, "sway-cursor-failed")


def sway_command(selected: dict[str, Any], command: str, receipt: _shared.Receipt, failure: str) -> None:
    socket = str(selected["socket"])
    argv, runtime, _ = backends._sway_argv(socket, [command])
    result = backends._bounded_command(argv, runtime=runtime, socket_path=socket)
    receipt.commands.append({"argv": argv, "returncode": result.get("returncode")})
    try:
        replies = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError):
        replies = []
    if not result.get("ok") or not isinstance(replies, list) or not replies or any(not isinstance(x, dict) or x.get("success") is not True for x in replies):
        raise ValueError(failure)


def set_sway_cursor(theme: str, size: int, receipt: _shared.Receipt) -> None:
    if not theme or len(theme) > 256 or any(ord(c) < 32 for c in theme):
        raise ValueError("invalid:cursor_theme")
    begin, end = "# settings-appearance-cursor-begin\n", "# settings-appearance-cursor-end\n"
    _sway_overrides.replace_block(begin, end, [f"seat * xcursor_theme {json.dumps(theme)} {size}\n"], receipt, "cursor-override-invalid", strict_order=True)
    if os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1":
        receipt.commands.append({"argv": ["swaymsg", "seat", "*", "xcursor_theme", theme, str(size)], "dryRun": True})
    else:
        _sway_cursor(theme, size, receipt)


def _input_markers(field: str) -> tuple[str, str]:
    return f"# settings-input-{field}-begin\n", f"# settings-input-{field}-end\n"


def input_block(field: str, value: Any) -> tuple[str, str, list[str]]:
    mouse = {"pointer_speed", "scroll_factor", "natural_scroll", "left_handed", "middle_button_emulation", "accel_profile"}
    booleans = {"natural_scroll": "natural_scroll", "left_handed": "left_handed", "middle_button_emulation": "middle_emulation",
                "tap_to_click": "tap", "touchpad_natural_scroll": "natural_scroll", "touchpad_left_handed": "left_handed",
                "touchpad_middle_button_emulation": "middle_emulation", "disable_while_typing": "dwt",
                "tap_and_drag": "drag", "tap_drag_lock": "drag_lock"}
    enums = {"accel_profile": ("accel_profile", {"flat", "adaptive"}),
             "touchpad_accel_profile": ("accel_profile", {"flat", "adaptive"}),
             "tap_button_map": ("tap_button_map", {"lrm", "lmr"}),
             "click_method": ("click_method", {"button_areas", "clickfinger", "none"}),
             "clickfinger_button_map": ("clickfinger_button_map", {"lrm", "lmr"}),
             "scroll_method": ("scroll_method", {"two_finger", "edge", "none"})}
    gestures = {
        "gesture_workspace_swipe": [
            "bindgesture swipe:3:right exec curl -sS -m 5 -X POST http://127.0.0.1:8787/api/v1/face/workspace -H 'Content-Type: application/json' -d '{\"direction\":\"prev\",\"carry\":false,\"ring\":[1,2,3]}'\n",
            "bindgesture swipe:3:left exec curl -sS -m 5 -X POST http://127.0.0.1:8787/api/v1/face/workspace -H 'Content-Type: application/json' -d '{\"direction\":\"next\",\"carry\":false,\"ring\":[1,2,3]}'\n"],
        "gesture_app_launcher": ["bindgesture swipe:3:up exec curl -sS -m 5 -X POST http://127.0.0.1:8787/api/v1/face/launch -H 'Content-Type: application/json' -d '{\"menu\":true}'\n"],
        "gesture_toggle_bar": ["bindgesture swipe:3:down exec curl -sS -m 5 -X POST http://127.0.0.1:8787/api/v1/face/bar -H 'Content-Type: application/json' -d '{\"action\":\"toggle\"}'\n"],
    }
    begin, end = _input_markers(field)
    if field in gestures:
        if not isinstance(value, bool): raise ValueError("invalid:" + field)
        return begin, end, gestures[field] if value else []
    kind = "pointer" if field in mouse else "touchpad"
    if field in {"scroll_factor", "touchpad_scroll_factor"}:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"invalid:{field}:number-required")
        if not 0.1 <= value <= 10:
            raise ValueError(f"invalid:{field}:range")
        key, rendered = "scroll_factor", str(value)
    elif field in {"pointer_speed", "touchpad_pointer_speed"}:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not -1 <= value <= 1: raise ValueError("invalid:" + field)
        key, rendered = "pointer_accel", str(value)
    elif field in booleans:
        if not isinstance(value, bool): raise ValueError("invalid:" + field)
        key = booleans[field]
        rendered = "enabled" if value else "disabled"
    elif field == "disable_on_external_mouse":
        if not isinstance(value, bool): raise ValueError("invalid:" + field)
        key, rendered = "events", "disabled_on_external_mouse" if value else "enabled"
    elif field in enums:
        key, allowed = enums[field]
        if not isinstance(value, str) or value not in allowed: raise ValueError("invalid:" + field)
        rendered = value
    else:
        raise ValueError("unsupported:" + field)
    return begin, end, [f"input type:{kind} {key} {rendered}\n"]


def _set_region(field: str, value: Any, receipt: _shared.Receipt) -> None:
    if field == "locale":
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", value):
            raise ValueError("invalid:locale")
        assignment = "LANG=" + value
    else:
        if value not in ("metric", "imperial"):
            raise ValueError("invalid:measurement_units")
        assignment = "LC_MEASUREMENT=" + ("C.UTF-8" if value == "metric" else "en_US.UTF-8")
    path = _etc() / "locale.conf"
    receipt.backup(path)
    binary = shutil.which("update-locale") or "/usr/sbin/update-locale"
    argv = [binary, f"--locale-file={path}", assignment]
    if os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1":
        receipt.commands.append({"argv": argv, "dryRun": True})
        return
    ok, _ = _command(argv, receipt)
    if not ok:
        raise ValueError("localectl-failed")
    receipt.changed = True


_SCREEN_IDLE_LAUNCHER = str(Path(__file__).resolve().parent.parent / "caduceus-screen-idle")


def _screen_idle_running(environment: dict[str, str]) -> bool:
    uid = str(pwd.getpwnam(_shared.OWNER_USER).pw_uid)
    result = owner_run(["pgrep", "-u", uid, "-x", "swayidle"], environment)
    if result.returncode not in (0, 1):
        raise ValueError("swayidle-observation-failed")
    return result.returncode == 0


def _restart_screen_idle(seconds: int, environment: dict[str, str], receipt: _shared.Receipt) -> None:
    uid = str(pwd.getpwnam(_shared.OWNER_USER).pw_uid)
    stop = ["pkill", "-u", uid, "-x", "swayidle"]
    result = owner_run(stop, environment)
    receipt.commands.append({"argv": stop, "returncode": result.returncode})
    if result.returncode not in (0, 1): raise ValueError("swayidle-stop-failed")
    deadline = time.monotonic() + 3
    while _screen_idle_running(environment):
        if time.monotonic() >= deadline: raise ValueError("swayidle-stop-timeout")
        time.sleep(0.05)
    if seconds:
        owner_spawn([_SCREEN_IDLE_LAUNCHER], environment)
        receipt.commands.append({"argv": [_SCREEN_IDLE_LAUNCHER], "spawned": True})
        deadline = time.monotonic() + 3
        while not _screen_idle_running(environment):
            if time.monotonic() >= deadline: raise ValueError("swayidle-start-timeout")
            time.sleep(0.05)


def _set_power_profile(value: str, receipt: _shared.Receipt) -> None:
    ok, _ = _command(["powerprofilesctl", "set", value], receipt)
    if not ok:
        raise ValueError("power-profile-set-failed")
    ok, current = _command(["powerprofilesctl", "get"], receipt)
    if not ok or current != value:
        raise ValueError("power-profile-readback-mismatch")


def _restore_power_profile(value: str, receipt: _shared.Receipt) -> None:
    ok, current = _command(["powerprofilesctl", "get"], receipt)
    if not ok or current != value:
        _set_power_profile(value, receipt)


def _restore_charge_limit(path: Path, value: bool) -> None:
    if _hardware.charge_limit(path) is not value:
        _hardware.write_charge_limit(path, value)


def _reload_logind(receipt: _shared.Receipt) -> None:
    result = systemctl("kill", "-s", "HUP", "systemd-logind", runner=_shared.run_command)
    receipt.commands.append({"argv": result.args, "returncode": result.returncode})
    if result.returncode != 0:
        raise ValueError("logind-reload-failed")


def _confirm_power_key(expected: str) -> str:
    # HUP dispatch can return before logind has parsed the new file.
    deadline = time.monotonic() + 2
    while True:
        observed = _logind_action("HandlePowerKey")
        if observed is not None and observed == expected:
            return observed
        if time.monotonic() >= deadline:
            raise ValueError("logind-power-key-observation-failed" if observed is None else "logind-power-key-shadowed")
        time.sleep(0.05)


_LID_KEYS = ("HandleLidSwitch", "HandleLidSwitchExternalPower", "HandleLidSwitchDocked")


def _confirm_lid_action(expected: str) -> str:
    deadline = time.monotonic() + 2
    while True:
        observed = [_logind_action(key) for key in _LID_KEYS]
        if all(value == expected for value in observed):
            return expected
        if time.monotonic() >= deadline:
            raise ValueError("logind-lid-action-observation-failed" if None in observed else "logind-lid-action-shadowed")
        time.sleep(0.05)


@dataclass
class _EnergyFile:
    edit: dict[str, Any]
    apply: Callable[[], None]
    restore: Callable[[], None]
    readback: Callable[[], Any]
    reconcile: bool = False


def _plan_power_profile(value: Any) -> tuple[str, str] | None:
    if not isinstance(value, str):
        raise ValueError("invalid:power_profile")
    active, choices = _options.power_profiles()
    if active is None:
        raise ValueError("unsupported:power-profiles-daemon-unavailable")
    if not any(choice["value"] == value for choice in choices):
        raise ValueError("invalid:power_profile")
    return (active, value) if active != value else None


def _plan_energy_file(field: str, value: Any, environment: dict[str, str] | None,
                      receipt: _shared.Receipt | None, preview: list[dict[str, Any]]) -> _EnergyFile | None:
    if field in {"screen_off_seconds", "sleep_seconds"}:
        if environment is None:
            raise ValueError("unsupported:" + _shared.SWAY_SESSION_UNAVAILABLE)
        for name, item in value.items():
            if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 86400:
                raise ValueError("invalid:" + name)
        screen_off, sleep_sec = screen_idle.read_config(_shared.home())
        screen_off = value.get("screen_off_seconds", screen_off)
        sleep_sec = value.get("sleep_seconds", sleep_sec)
        path = _shared.home() / ".config/sway/screen-idle.json"
        payload = (json.dumps({"screen_off_seconds": screen_off, "sleep_seconds": sleep_sec}) + "\n").encode()
        if receipt is None:
            preview.extend([{"write": str(path), "contents": payload.decode(), "dryRun": True},
                            {"argv": ["pkill", "-u", _shared.OWNER_USER, "-x", "swayidle"], "dryRun": True},
                            {"argv": [_SCREEN_IDLE_LAUNCHER], "dryRun": True, "spawn": bool(screen_off or sleep_sec)}])
            return
        owner = pwd.getpwnam(_shared.OWNER_USER)
        edit = {"path": path, "candidate": payload, "mode": 0o644,
                "owner": (owner.pw_name, grp.getgrgid(owner.pw_gid).gr_name)}

        def read_screen():
            observed_screen, observed_sleep = screen_idle.read_config(_shared.home())
            running = _screen_idle_running(environment)
            if (observed_screen, observed_sleep) != (screen_off, sleep_sec) or running != bool(screen_off or sleep_sec):
                raise ValueError("screen-idle-readback-mismatch")
            return {"screen_off_seconds": observed_screen, "sleep_seconds": observed_sleep, "swayidle": running}

        return _EnergyFile(edit, lambda: _restart_screen_idle(screen_off or sleep_sec, environment, receipt),
                           lambda: _restart_screen_idle(any(screen_idle.read_config(_shared.home())), environment, receipt),
                           read_screen, reconcile=True)
    if field == "charge_limit":
        enabled = _shared.boolean(value, field)
        sysfs = _hardware.conservation_mode()
        if sysfs is None:
            raise ValueError("unsupported:charge_limit")
        original = _hardware.charge_limit(sysfs)
        if original is None:
            raise ValueError("charge-limit-unreadable")
        mode = "1" if enabled else "0"
        drop_in = _etc() / _hardware.CHARGE_LIMIT_DROP_IN
        rule = f"w {sysfs} - - - - {mode}\n"
        if drop_in.is_symlink():
            raise ValueError("charge-limit-drop-in-is-symlink")
        if receipt is None:
            preview.extend([{"write": str(drop_in), "contents": rule, "dryRun": True},
                            {"write": str(sysfs), "contents": mode, "dryRun": True}])
            return
        def apply_charge():
            if original is not enabled:
                _hardware.write_charge_limit(sysfs, enabled)
                receipt.changed = True

        def read_charge():
            observed = _hardware.charge_limit(sysfs)
            if observed is not enabled:
                raise ValueError("charge-limit-readback-mismatch")
            return observed

        return _EnergyFile({"path": drop_in, "candidate": rule.encode()}, apply_charge,
                           lambda: _restore_charge_limit(sysfs, original), read_charge,
                           reconcile=original is not enabled)
    if field == "lid_action":
        if not isinstance(value, str) or not any(row["value"] == value for row in _options.lid_actions()):
            raise ValueError("invalid:lid_action")
        if not _hardware.battery_values() or not _hardware.lid_switch():
            raise ValueError("unsupported:lid-switch-absent")
        path = _etc() / "systemd/logind.conf.d/60-appliance-lid.conf"
        text = "[Login]\n" + "".join(f"{key}={value}\n" for key in _LID_KEYS)
        if receipt is None:
            preview.extend([{"write": str(path), "contents": text, "dryRun": True},
                            {"argv": ["systemctl", "kill", "-s", "HUP", "systemd-logind"], "dryRun": True}])
            return
        original = {key: _logind_action(key) for key in _LID_KEYS}

        def restore_lid():
            _reload_logind(receipt)
            deadline = time.monotonic() + 2
            while True:
                observed = {key: _logind_action(key) for key, prior in original.items() if prior is not None}
                if all(observed[key] == original[key] for key in observed):
                    return
                if time.monotonic() >= deadline:
                    raise ValueError("logind-lid-action-observation-failed" if None in observed.values()
                                     else "logind-lid-action-shadowed")
                time.sleep(0.05)

        return _EnergyFile({"path": path, "candidate": text.encode()}, lambda: _reload_logind(receipt),
                           restore_lid, lambda: _confirm_lid_action(value))
    if field != "power_button_action":
        raise ValueError("unsupported:" + field)
    if not isinstance(value, str) or value not in _POWER_BUTTON_ACTIONS:
        raise ValueError("invalid:power_button_action")
    path = _etc() / "systemd/logind.conf.d/60-appliance-power.conf"
    text = f"[Login]\nHandlePowerKey={value}\n"
    if receipt is None:
        preview.extend([{"write": str(path), "contents": text, "dryRun": True},
                        {"argv": ["systemctl", "kill", "-s", "HUP", "systemd-logind"], "dryRun": True}])
        return
    original_key = _logind_action("HandlePowerKey")

    def restore_key():
        _reload_logind(receipt)
        if original_key is not None:
            _confirm_power_key(original_key)

    return _EnergyFile({"path": path, "candidate": text.encode()}, lambda: _reload_logind(receipt),
                       restore_key, lambda: _confirm_power_key(value))


def _write_energy(changes: dict[str, Any]) -> dict[str, Any]:
    for field in changes:
        if field in _hardware.SYSTEM_FIELDS:
            raise ValueError("unsupported:system-owned")
    idle_changes = {field: changes[field] for field in ("screen_off_seconds", "sleep_seconds") if field in changes}
    environment = _screen_environment() if idle_changes else None
    if idle_changes and environment is None:
        raise ValueError("unsupported:" + _shared.SWAY_SESSION_UNAVAILABLE)
    preview: list[dict[str, Any]] = []
    dry_run = os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1"
    receipt = None if dry_run else _shared.Receipt("energy", list(changes))
    files: dict[str, _EnergyFile] = {}
    profile = None
    try:
        for field, value in changes.items():
            if field in idle_changes:
                if field != next(iter(idle_changes)):
                    continue
                value = idle_changes
            if field == "power_profile":
                profile = _plan_power_profile(value)
                if dry_run and profile is not None:
                    preview.append({"argv": ["powerprofilesctl", "set", profile[1]], "dryRun": True})
            else:
                plan = _plan_energy_file(field, value, environment, receipt, preview)
                if plan is not None:
                    files[field] = plan
    except Exception as error:
        if receipt is not None:
            failed = receipt.finish(False, error=str(error))
            raise _shared.ReceiptFailure(str(error), failed["receipt"]) from error
        raise
    if receipt is None:
        return {"ok": True, "changed": False, "mutation_performed": False, "dryRun": True, "commands": preview,
                "receipt": {"kind": "energy", "fields": list(changes), "ok": True,
                            "changed": False, "backups": [], "commands": preview}}

    undo: list[Callable[[], None]] = []
    parts: dict[str, Any] = {}
    result: dict[str, Any] = {}
    live: dict[str, Any] = {}
    apply_pending = replaced = False

    def check():
        for plan in files.values():
            plan.edit["path"].parent.mkdir(parents=True, exist_ok=True)

    def verify():
        nonlocal apply_pending
        for field, plan in files.items():
            if plan.edit["path"].read_bytes() != plan.edit["candidate"]:
                signal = "charge-limit-drop-in-readback-mismatch" if field == "charge_limit" else f"energy-file-readback-mismatch:{field}"
                raise ValueError(signal)
        apply_pending = True

    def reload():
        nonlocal apply_pending, replaced
        if apply_pending:
            apply_pending = False
            replaced = True
            for plan in files.values():
                plan.apply()
            return
        # Nidus restores the original files before calling us again, even if
        # verify failed before the first reload. Try every live restoration.
        failures = []
        for plan in reversed(list(files.values())):
            try:
                plan.restore()
            except Exception as error:
                failures.append(named_signal(error, "settings-energy"))
        if failures:
            raise ValueError(":".join(failures))

    def readback():
        if not replaced:
            # The nidus skips reload for identical bytes. Reconcile the sysfs
            # value and the swayidle consumer even when their files agree.
            for plan in files.values():
                if plan.reconcile:
                    undo.append(plan.restore)
                    plan.apply()
        for field, plan in files.items():
            live[field] = plan.readback()
        result.update(receipt.finish(True, replaced or receipt.changed))

    try:
        if profile is not None:
            old, new = profile
            undo.append(lambda: _restore_power_profile(old, receipt))
            _set_power_profile(new, receipt)
            receipt.changed = True
        if files:
            parts = write([plan.edit for plan in files.values()], check=check, verify=verify,
                          reload=reload, readback=readback)
            parts["attempt"]["attempted"] |= bool(undo)
            parts["attempt"]["readback"] = live
        else:
            readback()
        return {**parts, **result}
    except Exception as error:
        cause = error.cause if isinstance(error, WriteError) else error
        if isinstance(error, WriteError):
            parts = error.parts
            parts["attempt"]["attempted"] |= bool(undo)
        failures = [named_signal(item, "settings-energy") for item in error.restore_errors] if isinstance(error, WriteError) else []
        for restore in reversed(undo):
            try:
                restore()
            except Exception as rollback_error:
                failures.append(named_signal(rollback_error, "settings-energy"))
        signal = named_signal(cause, "settings-energy")
        if failures:
            signal = ":".join(["rollback-failed", *failures, signal])
        if parts:
            parts["final_receipt"] = {"ok": False, "first_missing_signal": nullable_signal(signal)}
        failure = receipt.finish(False, error=signal)
        return {**parts, **failure, "changed": False, "mutation_performed": bool(failures)}


def _set(kind: str, changes: dict[str, Any]) -> dict[str, Any]:
    if not changes:
        raise ValueError("no-fields-supplied")
    for field in changes:
        if field not in _shared.FIELDS[kind]:
            raise ValueError("unsupported:" + field)
    if kind == "energy":
        return _write_energy(changes)
    receipt = _shared.Receipt(kind, list(changes))
    reload_attempted = False
    try:
        for field, value in changes.items():
            {"keyboard": _set_keyboard, "region": _set_region}[kind](field, value, receipt)
        if kind == "keyboard" and receipt.changed:
            if os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1":
                receipt.commands.append({"argv": ["swaymsg", "reload"], "dryRun": True})
            else:
                reload_attempted = True
                _sway_reload(receipt)
        answer = receipt.finish(True, receipt.changed)
        if os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1":
            answer.update(dryRun=True, commands=receipt.commands)
        return answer
    except Exception as error:
        mutated = receipt.changed
        signal = str(error)
        try:
            receipt.restore_backups()
            if reload_attempted:
                _sway_reload(receipt)
            uncertain = False
        except Exception as rollback_error:
            signal = "rollback-failed:" + str(rollback_error) + ":" + signal
            uncertain = mutated
        failure = receipt.finish(False, error=signal)
        raise _shared.ReceiptFailure(signal, failure["receipt"], uncertain) from error
