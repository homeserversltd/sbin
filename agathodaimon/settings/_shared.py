"""Caduceus desktop settings actuator.

The module deliberately keeps file edits surgical and command results authoritative.
It supports the direct launcher grammar used by the seven settings launchers.
"""
from __future__ import annotations

import configparser
import os
import pwd
import re
import shutil
import subprocess
import tempfile
import unicodedata
import uuid
from pathlib import Path
from typing import Any, Iterable, Sequence

from agathodaimon.lib.owner_session import OWNER_HOME, OWNER_SESSION_TOOLS, OWNER_USER
from agathodaimon._nidus.receipt_fields import nullable_signal


FIELDS: dict[str, tuple[str, ...]] = {
    "display": ("resolution", "refresh_rate", "scale", "orientation", "brightness", "hdr", "adaptive_sync"),
    "appearance": ("color_scheme", "theme", "theme_color", "wallpaper", "icon_theme", "cursor_theme", "font", "cursor_size", "font_size", "text_scale"),
    "sound": ("output_device", "input_device", "volume", "input_volume", "muted", "input_muted", "card_profile", "test_tone"),
    "input": ("keyboard_layout", "keyboard_variant", "key_repeat", "repeat_delay_ms", "repeat_interval_ms",
              "pointer_speed", "scroll_factor", "natural_scroll", "left_handed", "middle_button_emulation", "accel_profile",
              "tap_to_click", "touchpad_natural_scroll", "touchpad_pointer_speed", "touchpad_scroll_factor",
              "touchpad_middle_button_emulation", "disable_while_typing", "touchpad_left_handed", "touchpad_accel_profile",
              "tap_and_drag", "tap_drag_lock", "tap_button_map", "click_method", "clickfinger_button_map",
              "scroll_method", "disable_on_external_mouse", "gesture_workspace_swipe", "gesture_app_launcher", "gesture_toggle_bar"),
    "keyboard": ("keyboard_layout", "keyboard_variant", "caps_lock_behavior", "repeat_rate", "repeat_delay"),
    "region": ("locale", "measurement_units"),
    "energy": ("screen_off_seconds", "sleep_seconds", "power_button_action", "power_profile",
               "charge_limit", "battery_level", "battery_state", "lid_action"),
    "notifications": ("do_not_disturb",),
    "default-apps": ("browser", "mail", "photos", "music", "video", "documents", "spreadsheets", "presentations",
                     "pdf_viewer", "text_editor", "file_manager", "archive_manager", "terminal"),
    "datetime": ("timezone", "ntp_enabled", "automatic_timezone", "time_format", "local_time"),
}

SWAY_SESSION_UNAVAILABLE = "sway-session-unavailable"
CURSOR_FIELDS = {"cursor_size", "cursor_theme"}
APPEARANCE_THEME_FIELDS = frozenset({"color_scheme", "theme", "theme_color", "wallpaper"})


def home() -> Path:
    return Path(os.environ.get("CADUCEUS_SETTINGS_HOME", str(OWNER_HOME)))




def paths() -> dict[str, Path]:
    root = home() / ".config"
    return {
        "appearance": root / "gtk-3.0/settings.ini",
        "notifications": root / "dunst/dunstrc",
        "default-apps": root / "mimeapps.list",
    }




def command(argv: Sequence[str]) -> tuple[bool, str, subprocess.CompletedProcess[str]]:
    result = run_command(argv)
    output = (result.stdout or "").strip()
    return result.returncode == 0, output, result


def _pulse_input_muted() -> bool | None:
    result = run_command(["pactl", "get-source-mute", "@DEFAULT_SOURCE@"], locale="C")
    if result.returncode != 0:
        return None
    return {"Mute: yes": True, "Mute: no": False}.get((result.stdout or "").strip())


def scalar(value: Any, field: str) -> Any:
    if isinstance(value, dict):
        raise ValueError(f"invalid:{field}:type")
    return value


def boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"invalid:{field}:boolean-required")
    return value


def percentage(value: Any, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"invalid:{field}:percentage-required")
    text = str(value).strip()
    if text.endswith("%"):
        number = text[:-1]
    else:
        number = text
    try:
        amount = float(number)
    except ValueError as exc:
        raise ValueError(f"invalid:{field}:percentage-required") from exc
    if not 0 <= amount <= 100:
        raise ValueError(f"invalid:{field}:percentage-range")
    return f"{amount:g}%"










class ReceiptFailure(ValueError):
    def __init__(self, signal: str, receipt: dict[str, Any], mutation_performed: bool = False):
        super().__init__(signal)
        self.receipt = receipt
        self.mutation_performed = mutation_performed

    def reply(self) -> dict[str, Any]:
        return {"ok": False, "changed": False, "mutation_performed": self.mutation_performed,
                "first_missing_signal": nullable_signal(str(self)), "receipt": self.receipt}


def require(tool: str, field: str) -> None:
    if shutil.which(tool) is None: raise ValueError(f"unsupported:{field}")

def get_values(kind: str) -> dict[str, Any]:
    values: dict[str, Any] = {field: None for field in FIELDS[kind]}
    if kind == "appearance":
        import ast
        for field, key in (("color_scheme", "color-scheme"), ("icon_theme", "icon-theme"),
                           ("cursor_theme", "cursor-theme"), ("font", "font-name")):
            good, text, _ = command(["gsettings", "get", "org.gnome.desktop.interface", key])
            if good:
                try:
                    value = ast.literal_eval(text)
                    if isinstance(value, str):
                        values[field] = {"prefer-dark": "dark", "prefer-light": "light"}.get(value) if field == "color_scheme" else value
                except (ValueError, SyntaxError): pass
        for field, key in (("cursor_size", "cursor-size"), ("text_scale", "text-scaling-factor")):
            good, text, _ = command(["gsettings", "get", "org.gnome.desktop.interface", key])
            if good:
                try: values[field] = int(text) if field == "cursor_size" else float(text)
                except ValueError: pass
        from agathodaimon.settings import _parity
        if _parity.backends.select_backend():
            cursor = _parity.sway_cursor_override()
            if cursor is not None: values["cursor_theme"], values["cursor_size"] = cursor
        if isinstance(values["font"], str):
            match = re.search(r"\s+(\d+(?:\.\d+)?)$", values["font"])
            if match: values["font_size"] = float(match.group(1))
        from agathodaimon.settings.appearance import _theme_compile
        state = _theme_compile.load_state()
        if not isinstance(state, dict):
            raise ValueError("invalid:appearance-state")
        if values["color_scheme"] is None:
            pack = _theme_compile.themes().get(state.get("theme"), {})
            values["color_scheme"] = pack.get("color_scheme", "dark")
        for field in ("theme", "theme_color", "wallpaper"):
            if field in state:
                values[field] = state[field]
    elif kind == "sound":
        from agathodaimon.settings import _cmd
        if _cmd.pipewire_available():
            data = _cmd.pipewire_dump()
            values["output_device"] = _cmd.pipewire_default(data, "sink")
            values["input_device"] = _cmd.pipewire_default(data, "source")
            for field, target in (("volume", "@DEFAULT_AUDIO_SINK@"), ("input_volume", "@DEFAULT_AUDIO_SOURCE@")):
                good, out, _ = command(["wpctl", "get-volume", target])
                match = re.search(r"\bVolume:\s*(\d+(?:\.\d+)?)", out) if good else None
                if match:
                    values[field] = f"{round(float(match.group(1)) * 100)}%"
                if field == "volume" and good:
                    values["muted"] = "[MUTED]" in out
                elif field == "input_volume":
                    values["input_muted"] = "[MUTED]" in out if match else _pulse_input_muted()
            card = _cmd.pipewire_card(data, values["output_device"])
            profiles = _cmd.pipewire_profiles(card, "Profile")
            if profiles:
                values["card_profile"] = profiles[0].get("name")
            return {key: values.get(key) for key in FIELDS[kind]}
        ok, text, _ = command(["pactl", "info"])
        if ok:
            for line in text.splitlines():
                if line.startswith("Default Sink:"): values["output_device"] = line.split(":", 1)[1].strip()
                if line.startswith("Default Source:"): values["input_device"] = line.split(":", 1)[1].strip()
        for field, sub, target in (("volume", "get-sink-volume", "@DEFAULT_SINK@"), ("input_volume", "get-source-volume", "@DEFAULT_SOURCE@")):
            good, out, _ = command(["pactl", sub, target])
            values[field] = out.split("/")[1].strip() if good and "/" in out else (out or None if good else None)
        good, out, _ = command(["pactl", "get-sink-mute", "@DEFAULT_SINK@"]) ; values["muted"] = ("yes" in out.lower()) if good else None
        values["input_muted"] = _pulse_input_muted()
        _, values["card_profile"] = _default_card()
    elif kind == "input":
        from agathodaimon.settings.input._acts import read_values
        return read_values()["values"]
    elif kind == "notifications":
        good, out, _ = command(["dunstctl", "is-paused"]); values["do_not_disturb"] = ("true" in out.lower()) if good else None
    elif kind == "default-apps":
        from agathodaimon.settings import _programs
        rows = _programs.read_programs()["rows"]
        return {field: rows[field]["value"] for field in FIELDS[kind]}
    elif kind == "datetime":
        from agathodaimon.settings.datetime._acts import read_values
        return read_values()
    return {key: values.get(key) for key in FIELDS[kind]}


def _mark_external_change(receipt: Receipt) -> None:
    receipt.changed = True
    receipt.external_changed = True


def apply_appearance_theme(changes: dict[str, Any], receipt: Receipt, *, icon_theme: str | None = None) -> dict[str, Any]:
    from agathodaimon.settings.appearance import _theme_compile

    write_result: dict[str, Any] = {}
    try:
        state = _theme_compile.apply(changes, icon_theme=icon_theme, write_result=write_result,
                                     commands=receipt.commands)
    except Exception as error:
        if getattr(error, "restore_errors", None):
            _mark_external_change(receipt)
        raise
    if not isinstance(state, dict) or any(field not in state for field in changes):
        raise ValueError("invalid:appearance-state")
    if write_result.get("changed"):
        _mark_external_change(receipt)
    return state


def set_value(kind: str, field: str, value: Any, receipt: Receipt) -> None:
    if field not in FIELDS[kind]: raise ValueError("unsupported:"+field)
    if kind == "appearance":
        if field in APPEARANCE_THEME_FIELDS:
            apply_appearance_theme({field: value}, receipt)
            return
        if field in {"cursor_size", "font_size", "text_scale"}:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError("invalid:" + field)
            if field == "cursor_size":
                if int(value) != value or not 8 <= value <= 256: raise ValueError("invalid:cursor_size")
                require("gsettings", field)
                import ast
                from agathodaimon.settings import _parity
                dry_run = os.environ.get("CADUCEUS_SETTINGS_DRY_RUN") == "1"
                theme = get_values("appearance").get("cursor_theme")
                if not isinstance(theme, str) or not theme:
                    good_theme, raw_theme, _ = command(["gsettings", "get", "org.gnome.desktop.interface", "cursor-theme"])
                    try:
                        theme = ast.literal_eval(raw_theme) if good_theme else None
                    except (SyntaxError, ValueError):
                        theme = None
                if not isinstance(theme, str) or not theme:
                    theme = "default"
                good_old, old_size, _ = command(["gsettings", "get", "org.gnome.desktop.interface", "cursor-size"])
                if not dry_run and (not good_old or not old_size.isdigit()):
                    raise ValueError("cursor-size-observation-failed")
                cmd = ["gsettings", "set", "org.gnome.desktop.interface", "cursor-size", str(int(value))]
                if dry_run:
                    receipt.commands.append({"argv": cmd, "dryRun": True})
                else:
                    good, _, result = command(cmd)
                    receipt.commands.append({"argv": cmd, "returncode": result.returncode})
                    if not good: raise ValueError("command-failed:cursor_size")
                try:
                    _parity.set_sway_cursor(theme, int(value), receipt)
                except Exception as error:
                    receipt.restore_backups()
                    if not dry_run:
                        rollback = ["gsettings", "set", "org.gnome.desktop.interface", "cursor-size", old_size]
                        restored, _, result = command(rollback)
                        receipt.commands.append({"argv": rollback, "returncode": result.returncode})
                        if not restored: raise ValueError("cursor-gsettings-rollback-failed") from error
                    raise
                _mark_external_change(receipt)
                return
            elif field == "text_scale":
                if not 0.5 <= value <= 3: raise ValueError("invalid:text_scale")
                gkey, gval = "text-scaling-factor", str(float(value))
            else:
                if not 6 <= value <= 72: raise ValueError("invalid:font_size")
                font = get_values("appearance").get("font")
                if not font or not re.search(r"\s+\d+(?:\.\d+)?$", font): raise ValueError("unsupported:font_size")
                gkey, gval = "font-name", re.sub(r"\s+\d+(?:\.\d+)?$", " " + str(value), font)
            require("gsettings", field)
            cmd = ["gsettings", "set", "org.gnome.desktop.interface", gkey, gval]
            good, _, result = command(cmd); receipt.commands.append({"argv": cmd, "returncode": result.returncode})
            if not good: raise ValueError("command-failed:" + field)
            _mark_external_change(receipt)
            return
        val = str(scalar(value, field))
        gkey = {"icon_theme": "icon-theme", "cursor_theme": "cursor-theme", "font": "font-name"}[field]
        gval = val
        require("gsettings", field)
        from agathodaimon.settings import _parity
        set_cursor = field == "cursor_theme"
        if set_cursor:
            import ast
            good_old, old_theme, _ = command(["gsettings", "get", "org.gnome.desktop.interface", "cursor-theme"])
            try:
                previous_theme = ast.literal_eval(old_theme) if good_old else None
            except (SyntaxError, ValueError):
                previous_theme = None
            size = get_values("appearance").get("cursor_size")
            if not isinstance(previous_theme, str) or not isinstance(size, int):
                raise ValueError("cursor-theme-observation-failed")
        cmd=["gsettings","set","org.gnome.desktop.interface",gkey,gval]; good,_,result=command(cmd); receipt.commands.append({"argv":cmd,"returncode":result.returncode})
        if not good: raise ValueError("command-failed:"+field)
        if field == "icon_theme":
            _mark_external_change(receipt)
            from agathodaimon.settings.appearance import _theme_compile
            _theme_compile.sync_icon_theme(val)
        if set_cursor:
            try:
                _parity.set_sway_cursor(gval, size, receipt)
            except Exception as error:
                receipt.restore_backups()
                rollback = ["gsettings", "set", "org.gnome.desktop.interface", "cursor-theme", previous_theme]
                restored, _, result = command(rollback)
                receipt.commands.append({"argv": rollback, "returncode": result.returncode})
                if not restored: raise ValueError("cursor-gsettings-rollback-failed") from error
                raise
        _mark_external_change(receipt)
        return
    if kind == "sound":
        if field == "test_tone":
            if value is not True: raise ValueError("invalid:test_tone")
            sounds = [Path("/usr/share/sounds/freedesktop/stereo/audio-test-signal.oga"), Path("/usr/share/sounds/freedesktop/stereo/audio-volume-change.oga")]
            sample = next((path for path in sounds if path.is_file()), None)
            player = shutil.which("pw-play") or shutil.which("paplay")
            if sample is None or player is None: raise ValueError("unsupported:test_tone")
            cmd = [Path(player).name, str(sample)]
            good, _, result = command(cmd); receipt.commands.append({"argv": cmd, "returncode": result.returncode})
            if not good: raise ValueError("command-failed:test_tone")
            receipt.changed = True
            return
        from agathodaimon.settings import _cmd
        if field == "input_muted":
            val = "1" if boolean(value, field) else "0"
            pipewire = _cmd.pipewire_available()
            if pipewire:
                cmd = ["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", val]
                good, _, result = command(cmd)
                receipt.commands.append({"argv": cmd, "returncode": result.returncode})
                if good:
                    receipt.changed = True
                    return
                if not shutil.which("pactl"):
                    raise ValueError("command-failed:" + field)
            require("pactl", field)
            cmd = ["pactl", "set-source-mute", "@DEFAULT_SOURCE@", val]
            good, _, result = command(cmd)
            receipt.commands.append({"argv": cmd, "returncode": result.returncode})
            if not good:
                raise ValueError("command-failed:" + field)
            receipt.changed = True
            return
        if _cmd.pipewire_available():
            if field in ("output_device", "input_device"):
                name = scalar(value, field)
                media_class = "Audio/Sink" if field == "output_device" else "Audio/Source"
                data = _cmd.pipewire_dump()
                node = next((item for item in _cmd.pipewire_nodes(data, media_class)
                             if _cmd.pipewire_props(item).get("node.name") == name and item.get("id") is not None), None)
                if node is None: raise ValueError("invalid:" + field)
                cmd = ["wpctl", "set-default", str(node["id"])]
            elif field in ("volume", "input_volume"):
                target = "@DEFAULT_AUDIO_SINK@" if field == "volume" else "@DEFAULT_AUDIO_SOURCE@"
                cmd = ["wpctl", "set-volume", target, percentage(value, field)]
            elif field == "muted":
                cmd = ["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "1" if boolean(value, field) else "0"]
            else:
                if (not isinstance(value, str) or not 1 <= len(value) <= 256
                        or any(unicodedata.category(c) == "Cc" for c in value)):
                    raise ValueError("invalid:card_profile")
                data = _cmd.pipewire_dump()
                card = _cmd.pipewire_card(data, _cmd.pipewire_default(data, "sink"))
                if card is None or card.get("id") is None: raise ValueError("unsupported:card_profile")
                profile = next((item for item in _cmd.pipewire_profiles(card, "EnumProfile")
                                if item.get("name") == value and item.get("available") is not False
                                and item.get("available") != "no"
                                and item.get("index") is not None), None)
                if profile is None: raise ValueError("invalid:card_profile")
                cmd = ["wpctl", "set-profile", str(card["id"]), str(profile["index"])]
            good, _, result = command(cmd)
            receipt.commands.append({"argv": cmd, "returncode": result.returncode})
            if not good: raise ValueError("command-failed:" + field)
            receipt.changed = True
            return
        if field == "card_profile":
            card, _ = _default_card()
            if not card: raise ValueError("unsupported:card_profile")
            if not isinstance(value, str) or not value or len(value) > 256 or any(ord(c) < 32 for c in value): raise ValueError("invalid:card_profile")
            cmd = ["pactl", "set-card-profile", card, value]
            good, _, result = command(cmd); receipt.commands.append({"argv": cmd, "returncode": result.returncode})
            if not good: raise ValueError("command-failed:card_profile")
            receipt.changed = True
            return
        require("pactl",field); val=percentage(value,field) if field in ("volume","input_volume") else ("1" if boolean(value,field) else "0") if field=="muted" else str(scalar(value,field))
        commands={"volume":["pactl","set-sink-volume","@DEFAULT_SINK@",val],"input_volume":["pactl","set-source-volume","@DEFAULT_SOURCE@",val],"muted":["pactl","set-sink-mute","@DEFAULT_SINK@",val],"output_device":["pactl","set-default-sink",val],"input_device":["pactl","set-default-source",val]}; cmd=commands[field]; good,_,result=command(cmd); receipt.commands.append({"argv":cmd,"returncode":result.returncode})
        if not good: raise ValueError("command-failed:"+field)
        receipt.changed = True
        return
    if kind == "notifications":
        if field != "do_not_disturb": raise ValueError("unsupported:"+field)
        require("dunstctl",field); val="true" if boolean(value,field) else "false"; cmd=["dunstctl","set-paused",val]; good,_,result=command(cmd); receipt.commands.append({"argv":cmd,"returncode":result.returncode})
        if not good: raise ValueError("command-failed:do_not_disturb")
        return
    raise ValueError("unsupported:"+field)


from agathodaimon.settings._receipt import Receipt as _SettingsReceipt


class Receipt(_SettingsReceipt):
    def __init__(self, kind: str, fields: list[str]) -> None:
        # Refuse the whole non-Sway cursor request before allocating a legacy
        # settings receipt or changing another field in a mixed request.
        if kind == "appearance" and CURSOR_FIELDS.intersection(fields):
            from agathodaimon.settings import _parity
            if not _parity.backends.select_backend():
                raise ValueError("unsupported:" + SWAY_SESSION_UNAVAILABLE)
        super().__init__(kind, fields)

    def restore_backups(self) -> None:
        from agathodaimon.settings import _sway_overrides
        target = _sway_overrides.path()
        if target in self._saved:
            metadata = next(item for item in self.backups if item["path"] == str(target))
            _sway_overrides.restore_backup(target, self._saved[target], metadata)
            del self._saved[target]
        super().restore_backups()


from agathodaimon.settings._ini import ini_read, ini_get, ini_set, set_file_value
from agathodaimon.settings._cmd import run_command, owner_session_command, _default_card
