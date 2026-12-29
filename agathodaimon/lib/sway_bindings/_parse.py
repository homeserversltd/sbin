"""Read literal desktop shortcuts without evaluating the configuration."""
from __future__ import annotations

import glob
import json
import os
import re
from pathlib import Path


_MEDIA_KEYS = {
    "XF86AudioRaiseVolume": "Volume Up", "XF86AudioLowerVolume": "Volume Down",
    "XF86AudioMute": "Mute", "XF86AudioMicMute": "Microphone Mute",
    "XF86AudioPlay": "Play", "XF86AudioPause": "Pause", "XF86AudioStop": "Stop",
    "XF86AudioNext": "Next Track", "XF86AudioPrev": "Previous Track",
    "XF86AudioForward": "Fast Forward", "XF86AudioRewind": "Rewind",
    "XF86AudioMedia": "Media", "XF86AudioPlayPause": "Play/Pause",
}
_KEY_NAMES = {
    "mod4": "Super", "super": "Super", "mod1": "Alt", "alt": "Alt",
    "control": "Ctrl", "ctrl": "Ctrl", "mod5": "AltGr", "shift": "Shift",
    "return": "Enter", "kp_enter": "Keypad Enter", "space": "Space", "tab": "Tab",
    "iso_left_tab": "Back Tab", "escape": "Esc", "delete": "Delete", "print": "Print Screen",
    "up": "Up", "down": "Down", "left": "Left", "right": "Right",
    "page_up": "Page Up", "page_down": "Page Down", "button1": "Left Mouse Button",
    "mouse:272": "Left Mouse Button", "mouse:273": "Right Mouse Button",
    "mouse:274": "Middle Mouse Button",
    **{key.lower(): label for key, label in _MEDIA_KEYS.items()},
    "xf86monbrightnessup": "Brightness Up", "xf86monbrightnessdown": "Brightness Down",
    "xf86kbdbrightnessup": "Keyboard Brightness Up", "xf86kbdbrightnessdown": "Keyboard Brightness Down",
    "xf86touchpadtoggle": "Toggle Touchpad", "xf86wlan": "Wi-Fi",
    "xf86calculator": "Calculator", "xf86poweroff": "Power Off", "xf86sleep": "Sleep",
}


def _key_name(part: str) -> str:
    lower = part.lower()
    if lower in _KEY_NAMES:
        return _KEY_NAMES[lower]
    if lower.startswith("xf86") and len(part) > 4:
        return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", part[4:])
    return part.upper() if len(part) == 1 and part.isalpha() else part


def key_parts(keys: str) -> list[str]:
    return [_key_name(part.strip()) for part in keys.split("+") if part.strip()]


def last_key(keys: str) -> str:
    return keys.rsplit("+", 1)[-1].strip()


def human_keys(keys: str) -> str:
    return "+".join(key_parts(keys))


def _read(path: str) -> str:
    try:
        return Path(os.path.expanduser(path)).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def hypr_lua_lines(path: Path) -> list[str]:
    # Strip Lua comments, not comment-like text inside quoted strings.
    tokens = r'''--\[(=*)\[.*?\]\1\]|--[^\n]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*' '''.strip()
    try:
        source = path.read_text(encoding="utf-8")
    except OSError:
        source = ""
    text = re.sub(tokens, lambda match: (" " + "\n" * match[0].count("\n")) if match[0].startswith("--") else match[0],
                  source, flags=re.DOTALL)
    return text.splitlines()


def logical_lines(text: str):
    pending = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        slashes = len(stripped) - len(stripped.rstrip("\\"))
        if slashes % 2:
            pending += stripped[:-1] + " "
        else:
            yield pending + line
            pending = ""
    if pending:
        yield pending


def tokens_with_spans(line: str) -> tuple[list[str], list[tuple[int, int]], int]:
    tokens = []
    spans = []
    token = []
    start = None
    quote = None
    index = 0
    end = len(line)
    while index < len(line):
        char = line[index]
        if quote is None and char == "#":
            end = index
            break
        if char == "\\" and index + 1 < len(line):
            if start is None:
                start = index
            token.append(line[index + 1])
            index += 2
            continue
        if quote is not None:
            if char == quote:
                quote = None
            else:
                token.append(char)
            index += 1
            continue
        if char in ("'", '"'):
            if start is None:
                start = index
            quote = char
        elif char.isspace():
            if start is not None:
                tokens.append("".join(token))
                spans.append((start, index))
                token = []
                start = None
        else:
            if start is None:
                start = index
            token.append(char)
        index += 1
    if start is not None:
        tokens.append("".join(token))
        spans.append((start, end))
    return tokens, spans, end


def expand_variables(value: str, variables: dict[str, str]) -> str:
    for _ in range(8):
        expanded = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)",
                          lambda match: variables.get(match.group(1), match.group(0)), value)
        if expanded == value:
            break
        value = expanded
    return value


NAME_PREFIX = "# name:"


def sway_bindings(paths: list[Path], *, detailed: bool = False):
    variables: dict[str, str] = {}
    modes: list[str] = []
    bindings = []
    valued_options = {"--input-device"}
    for path in paths:
        name = ""
        for line in logical_lines(_read(str(path))):
            stripped = line.strip()
            if stripped.startswith(NAME_PREFIX):
                name = stripped[len(NAME_PREFIX):].strip()
                continue
            tokens, spans, line_end = tokens_with_spans(line)
            if not tokens:
                continue
            bind_name, name = name, ""
            command = tokens[0]
            if command == "set" and len(tokens) >= 3 and tokens[1].startswith("$"):
                variables[tokens[1][1:]] = " ".join(tokens[2:])
                continue
            if command == "mode" and len(tokens) > 1 and "{" in line[:line_end]:
                modes.append(expand_variables(tokens[1], variables))
                continue
            if line.lstrip().startswith("}"):
                if modes:
                    modes.pop()
                continue
            if command not in {"bindsym", "bindcode"}:
                continue
            index = 1
            options = []
            while index < len(tokens) and tokens[index].startswith("--"):
                option = tokens[index]
                options.append(line[spans[index][0]:spans[index][1]])
                index += 1
                if option in valued_options and index < len(tokens):
                    options.append(line[spans[index][0]:spans[index][1]])
                    index += 1
            if index + 1 >= len(tokens):
                continue
            keys = expand_variables(tokens[index], variables)
            command_text = line[spans[index + 1][0]:line_end].strip()
            if not command_text:
                continue
            if detailed:
                bindings.append({"keys": keys, "name": bind_name, "command": command_text,
                                 "flags": options, "editable": (not modes and command == "bindsym"
                                    and not re.search(r"(?:^|\+)(?:button[0-9]+|BTN_[A-Za-z0-9_]+)$", keys)),
                                 "mode": modes[-1] if modes else None, "type": command})
            else:
                if modes:
                    command_text = f"mode {modes[-1]} · {command_text}"
                bindings.append((keys, bind_name, command_text))
    return bindings


_HYPR_COMMAND_NAMES = {
    "dolphin": "Open files", "kitty": "Open terminal", "uwsm app -- kitty": "Open terminal",
    "fuzzel --show drun": "Open app launcher", "kate": "Open text editor",
    "killactive": "Close window", "window.close": "Close window",
    "fullscreen": "Full screen on or off", "window.fullscreen": "Full screen on or off",
    "resizewindow": "Resize window with the mouse", "window.drag": "Move window with the mouse",
}


def _hypr_action_name(keys: str, dispatcher: str, args: str) -> str:
    key = last_key(keys)
    if key.lower().startswith("xf86"):
        return _key_name(key)
    if dispatcher == "exec":
        if "/api/v1/face/bar" in args:
            return "Show or hide the bar"
        if "/api/v1/face/screenshot" in args:
            mode = re.search(r'"mode"\s*:\s*"(\w+)"', args)
            return {"area": "Screenshot of an area", "full": "Screenshot of the full screen",
                    "window": "Screenshot of the focused window"}.get(mode[1] if mode else "", "Take a screenshot")
        if args.endswith("alt-tab.sh forward"):
            return "Next window"
        if args.endswith("alt-tab.sh backward"):
            return "Previous window"
        if args.endswith("/asr-ptt"):
            return "Push to talk"
        return _HYPR_COMMAND_NAMES.get(args, "")
    if dispatcher in {"workspace", "movetoworkspace", "focus", "window.move"}:
        workspace = re.search(r'\bworkspace\s*=\s*"?([\w+-]+)', args)
        target = workspace[1] if workspace else args if dispatcher in {"workspace", "movetoworkspace"} else ""
        if target:
            moving = dispatcher in {"movetoworkspace", "window.move"}
            if target in {"e-1", "e+1"}:
                direction = "next" if target == "e+1" else "previous"
                return f"Move window to {direction} workspace" if moving else f"{direction.title()} workspace"
            return f"Move window to workspace {target}" if moving else f"Workspace {target}"
    if dispatcher in {"movefocus", "movewindow", "focus", "window.move"}:
        direction = re.search(r'\bdirection\s*=\s*"(\w+)"', args)
        direction = direction[1] if direction else {"u": "up", "d": "down", "l": "left", "r": "right"}.get(args, "")
        if direction:
            verb = "Focus" if dispatcher in {"focus", "movefocus"} else "Move"
            return f"{verb} window {direction}"
        if dispatcher == "movewindow" and key.startswith("mouse:"):
            return "Move window with the mouse"
    if dispatcher in {"window.resize", "resizeactive"}:
        delta = re.findall(r"-?\d+", args)
        if len(delta) == 2 and all(len(d) < 10 for d in delta):
            x, y = map(int, delta)
            size = "narrower" if x < 0 else "wider" if x > 0 else "shorter" if y < 0 else "taller"
            return f"Make window {size}"
        if not args and key.startswith("mouse:"):
            return "Resize window with the mouse"
    return _HYPR_COMMAND_NAMES.get(dispatcher, "")


def _hypr_row(keys: str, dispatcher: str, args: str, command: str, name: str = ""):
    return {"keys": keys, "name": name or _hypr_action_name(keys, dispatcher, args), "command": command}


_LUA_STRING = r'"(?:[^"\\]|\\.)*"'
_LUA_BIND = re.compile(rf'\s*hl\.bind\s*\(\s*({_LUA_STRING})\s*,\s*hl\.dsp\.([\w.]+)'
                       rf'\s*\(((?:{_LUA_STRING}|[^"()])*)\)\s*(?:,\s*\{{[^}}]*\}}\s*)?\)\s*;?\s*')


def hypr_lua_bindings(path: Path):
    """Read literal binds in the shipped Lua root; never evaluate the config."""
    strings = {}
    rows = []
    for line in hypr_lua_lines(path):
        try:
            var = re.fullmatch(rf'\s*local\s+(\w+)\s*=\s*({_LUA_STRING})\s*;?\s*', line)
            if var:
                strings[var[1]] = json.loads(var[2])
                continue
            unbind = re.fullmatch(rf'\s*hl\.unbind\s*\(\s*({_LUA_STRING})\s*\)\s*;?\s*', line)
            if unbind:
                key = json.loads(unbind[1])
                rows = [row for row in rows if row["keys"] != key]
                continue
            bind = _LUA_BIND.fullmatch(line)
            if not bind:
                continue
            keys, dispatcher, args = json.loads(bind[1]), bind[2], bind[3].strip()
            command = f"hl.dsp.{dispatcher}({args})"
            if dispatcher == "exec_cmd":
                literal = re.fullmatch(rf'(?:(\w+)\s*\.\.\s*)?({_LUA_STRING})', args)
                if literal and (literal[1] is None or literal[1] in strings):
                    args = strings.get(literal[1], "") + json.loads(literal[2])
                    dispatcher, command = "exec", "exec " + args
            rows.append(_hypr_row(keys, dispatcher, args, command))
        except json.JSONDecodeError:
            continue
    return rows


def hypr_conf_bindings(root: Path):
    """Legacy hyprlang: read the actual source chain rather than orphan fragments."""
    variables = {}
    active = set()
    rows = []

    def visit(path):
        try:
            path = path.resolve()
            if path in active or not path.is_file():
                return
        except (OSError, RuntimeError):
            return
        active.add(path)
        for line in logical_lines(_read(str(path))):
            line = re.split(r'(?<!#)#(?!#)', line, 1)[0].replace("##", "#")
            keyword, equal, value = line.partition("=")
            keyword, value = keyword.strip(), value.strip()
            if not equal:
                continue
            if keyword.startswith("$"):
                variables[keyword[1:]] = value
                continue
            value = expand_variables(value, variables)
            if keyword == "source":
                source = path.parent / os.path.expanduser(value)
                for included in sorted(glob.glob(str(source))):
                    visit(Path(included))
            elif re.fullmatch(r'bind[a-z]*|unbind', keyword):
                described = "d" in keyword[4:]
                parts = [part.strip() for part in value.split(",", 4 if described else 3)]
                if len(parts) < 2 or not parts[1]:
                    continue
                mods, key, *action = parts
                modifiers = re.split(r'[\s_]+', mods.upper()) if mods else []
                keys = "+".join([*modifiers, key])
                if keyword == "unbind":
                    rows[:] = [row for row in rows if row["keys"] != keys]
                    continue
                name = action.pop(0) if described and action else ""
                if action and action[0]:
                    dispatcher, *args = action
                    rows.append(_hypr_row(keys, dispatcher, args[0] if args else "", " ".join(action), name))
        active.remove(path)

    visit(root)
    return rows
