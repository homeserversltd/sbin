"""Compile unmanaged desktop theme overrides for the owner session.

This module intentionally owns only its files below ``~/.config``.  It does
not edit the Harmonia-managed Sway, Waybar, GTK, or Dunst configuration that
may include these drop-ins.
"""
from __future__ import annotations

import ast
import grp
import json
import math
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any, Mapping

from agathodaimon._nidus.lock import flock_fd
from agathodaimon._nidus.run import run as _nidus_run
from agathodaimon._nidus.write import WriteError, write as _nidus_write


OWNER = "owner"
SYSTEM_THEME_DIR = Path("/usr/share/homeserver/themes")
SYSTEM_WALLPAPER_DIR = Path("/usr/share/backgrounds/homeserver")
THEME_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
HEX_COLOR_RE = re.compile(r"#[0-9A-Fa-f]{6}\Z")
ICON_THEME_RE = re.compile(r"[^\x00-\x1f\x7f]{1,256}\Z")
PALETTE_KEYS = (
    "surface_0", "surface_1", "surface_2", "surface_3", "outline",
    "text", "text_secondary", "accent", "success", "warning", "error", "info",
)

_SURFACE_KEYS = ("surface_0", "surface_1", "surface_2", "surface_3")
_BASE_SURFACES = _SURFACE_KEYS[:3]
_INK_KEYS = ("text", "text_secondary", "success", "warning", "error", "info")

DARK_NIGHT = {
    "id": "dark-night",
    "name": "Dark Night",
    "color_scheme": "dark",
    "palette": {
        "surface_0": "#11161D",
        "surface_1": "#181F29",
        "surface_2": "#222B38",
        "surface_3": "#2E394A",
        "outline": "#4B5A70",
        "text": "#E6EDF5",
        "text_secondary": "#9AA8BC",
        "accent": "#7BA3C9",
        "success": "#A3BE8C",
        "warning": "#EAB308",
        "error": "#FB7185",
        "info": "#7DD3FC",
    },
}

LIGHT_DAY = {
    "id": "light-day",
    "name": "Light Day",
    "color_scheme": "light",
    "palette": {
        "surface_0": "#F3F5F8",
        "surface_1": "#FFFFFF",
        "surface_2": "#E7ECF2",
        "surface_3": "#D5DEE8",
        "outline": "#9FB0C4",
        "text": "#161E29",
        "text_secondary": "#4E5D70",
        "accent": "#2E5A88",
        "success": "#3D6B35",
        "warning": "#9A5B00",
        "error": "#BE123C",
        "info": "#1D4ED8",
    },
}

_BUILTIN_THEMES = {"dark": DARK_NIGHT, "light": LIGHT_DAY}
_BUILTIN_IDS = {pack["id"] for pack in _BUILTIN_THEMES.values()}
_GSETTINGS_SCHEMA = "org.gnome.desktop.interface"
_DEFAULT_ICONS = {"breeze", "breeze-dark", "Adwaita", ""}

_STATE_DEFAULTS = {"theme": "dark-night", "theme_color": None, "wallpaper": None}


def _home() -> Path:
    """Resolve the intended owner HOME while preserving explicit scratch HOME."""
    raw = os.environ.get("HOME")
    if os.geteuid() == 0 and (not raw or Path(raw).expanduser() == Path("/root")):
        return Path("/home/owner")
    if raw:
        candidate = Path(raw).expanduser()
        if candidate.is_absolute():
            return candidate
    try:
        return Path.home()
    except RuntimeError:
        return Path("/home/owner")


def _theme_dir() -> Path:
    return _home() / ".local/share/homeserver/themes"


def _wallpaper_dir() -> Path:
    return _home() / "Pictures/Wallpapers"


def _config_dir() -> Path:
    return _home() / ".config"


def _owner_ids() -> tuple[int, int]:
    user = pwd.getpwnam(OWNER)
    return user.pw_uid, grp.getgrnam(OWNER).gr_gid


def _regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _candidate_files(directory: Path, suffix: str) -> list[Path]:
    try:
        entries = list(directory.iterdir())
    except OSError:
        return []
    return sorted(
        (path for path in entries if path.suffix.lower() == suffix and _regular_file(path)),
        key=lambda path: (path.name.casefold(), path.name),
    )


def _normalize_pack(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    theme_id = raw.get("id")
    name = raw.get("name")
    scheme = raw.get("color_scheme")
    if (
        not isinstance(theme_id, str) or not THEME_ID_RE.fullmatch(theme_id)
        or not isinstance(name, str) or not name.strip() or len(name) > 128
        or any(ord(char) < 0x20 for char in name)
        or not isinstance(scheme, str) or scheme.lower() not in {"dark", "light"}
    ):
        return None

    palette = raw.get("palette")
    if not isinstance(palette, dict):
        palette = raw.get("colors")
    if not isinstance(palette, dict):
        palette = raw.get("seeds")
    if not isinstance(palette, dict):
        palette = raw
    normalized_palette: dict[str, str] = {}
    for key in PALETTE_KEYS:
        value = palette.get(key)
        if not isinstance(value, str) or not HEX_COLOR_RE.fullmatch(value):
            return None
        normalized_palette[key] = value
    scheme = scheme.lower()
    # White on a dark pack and black on a light pack must be viable fallbacks.
    surfaces = [_luminance(normalized_palette[key]) for key in _SURFACE_KEYS]
    if (scheme == "dark" and max(surfaces) > 0.12) or (scheme == "light" and min(surfaces) < 0.55):
        return None
    return {
        "id": theme_id,
        "name": name.strip(),
        "color_scheme": scheme,
        "palette": normalized_palette,
    }


def _read_pack(path: Path) -> dict[str, Any] | None:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1024 * 1024:
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        return None
    return _normalize_pack(raw)


def themes() -> dict[str, dict[str, Any]]:
    """Return house themes plus drop-ins; the two house IDs are reserved."""
    result = {pack["id"]: _normalize_pack(pack) for pack in _BUILTIN_THEMES.values()}
    for directory in (SYSTEM_THEME_DIR, _theme_dir()):
        for path in _candidate_files(directory, ".json"):
            pack = _read_pack(path)
            if pack is not None and pack["id"] not in _BUILTIN_IDS:
                result[pack["id"]] = pack
    return result


def wallpapers() -> list[str]:
    """List absolute, regular wallpaper paths from the two admitted roots."""
    roots = (SYSTEM_WALLPAPER_DIR, _wallpaper_dir())
    found: set[str] = set()
    for root in roots:
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for path in entries:
            if path.suffix.lower() not in {".png", ".jpg", ".jpeg", ".webp"}:
                continue
            if _regular_file(path):
                found.add(str(path.absolute()))
    return sorted(found, key=lambda value: (value.casefold(), value))


def drop_in_paths() -> dict[str, str]:
    """Return the owner-writable drop-in roots shown by GTK Settings."""
    return {"themes": str(_theme_dir().absolute()), "wallpapers": str(_wallpaper_dir().absolute())}


def _state_file() -> Path:
    return _config_dir() / "homeserver/appearance.json"


def _valid_theme_color(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str) and HEX_COLOR_RE.fullmatch(value):
        return value.upper()
    raise ValueError("invalid:theme_color")


def _valid_wallpaper(value: Any, available: set[str]) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str) and value in available:
        return value
    raise ValueError("invalid:wallpaper")


def load_state() -> dict[str, Any]:
    """Read and sanitize persisted state without creating or changing files."""
    current = dict(_STATE_DEFAULTS)
    path = _state_file()
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65536:
            return current
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        return current
    if not isinstance(stored, dict):
        return current

    available_themes = themes()
    available_wallpapers = set(wallpapers())
    theme = stored.get("theme")
    if isinstance(theme, str) and theme in available_themes:
        current["theme"] = theme
    try:
        current["theme_color"] = _valid_theme_color(stored.get("theme_color"))
    except ValueError:
        current["theme_color"] = None
    try:
        current["wallpaper"] = _valid_wallpaper(stored.get("wallpaper"), available_wallpapers)
    except ValueError:
        current["wallpaper"] = None
    if current["wallpaper"] is not None:
        scheme = available_themes[current["theme"]]["color_scheme"]
        current["wallpaper"] = _paired_wallpaper(current["wallpaper"], scheme, available_wallpapers)
    return current


def _ensure_directory(path: Path) -> None:
    """Create one directory safely, with owner ownership when running as root."""
    created = False
    try:
        path.mkdir(mode=0o755)
        created = True
    except FileExistsError:
        pass
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("appearance-path-not-directory")
    if created:
        os.chmod(path, 0o755)
        if os.geteuid() == 0:
            os.chown(path, *_owner_ids())


def _ensure_directories(paths: list[Path]) -> None:
    for path in paths:
        missing: list[Path] = []
        cursor = path
        while not cursor.exists():
            missing.append(cursor)
            parent = cursor.parent
            if parent == cursor:
                raise ValueError("appearance-path-parent-unavailable")
            cursor = parent
        try:
            cursor_metadata = cursor.lstat()
        except OSError as error:
            raise ValueError("appearance-path-parent-unavailable") from error
        if not stat.S_ISDIR(cursor_metadata.st_mode):
            raise ValueError("appearance-path-not-directory")
        for directory in reversed(missing):
            _ensure_directory(directory)
        _ensure_directory(path)


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color[index:index + 2], 16) / 255.0 for index in (1, 3, 5)]
    linear = [channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
              for channel in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast_ratio(c1: str, c2: str) -> float:
    low, high = sorted((_luminance(c1), _luminance(c2)))
    return (high + 0.05) / (low + 0.05)


def _on_color(bg_hex: str, palette: Mapping[str, str]) -> str:
    candidates = (palette["text"], palette["surface_0"], "#FFFFFF", "#000000")
    return max(candidates, key=lambda color: _contrast_ratio(color, bg_hex))


def _on_accent(palette: Mapping[str, str]) -> str:
    return _on_color(palette["accent"], palette)


def _ensure_contrast(fg_hex: str, bg_hexes: tuple[str, ...], min_ratio: float = 4.5) -> str:
    def passes(color: str) -> bool:
        return all(_contrast_ratio(color, bg) >= min_ratio for bg in bg_hexes)

    if passes(fg_hex):
        return fg_hex

    rgb = [int(fg_hex[index:index + 2], 16) for index in (1, 3, 5)]
    choices = []
    for endpoint, channel in (("#FFFFFF", 255), ("#000000", 0)):
        if not passes(endpoint):
            continue
        low, high, best = 0.0, 1.0, endpoint
        # Keep a passing emitted hex, not an unrounded intermediate color.
        for _ in range(16):
            amount = (low + high) / 2
            mixed = "#" + "".join(f"{round(c + amount * (channel - c)):02X}" for c in rgb)
            if passes(mixed):
                high, best = amount, mixed
            else:
                low = amount
        choices.append((high, best))
    if not choices:
        raise ValueError("theme-surfaces-have-no-contrast-endpoint")
    return min(choices)[1]


def _rgb(value: str) -> str:
    return ",".join(str(int(value[index:index + 2], 16)) for index in (1, 3, 5))


def _kde_sections(palette: Mapping[str, str]) -> dict[str, dict[str, str]]:
    on_accent = _on_accent(palette)
    semantic = {
        "DecorationFocus": palette["accent"],
        "DecorationHover": palette["accent"],
        "ForegroundActive": palette["accent_ink"],
        "ForegroundInactive": palette["text_secondary"],
        "ForegroundLink": palette["info"],
        "ForegroundNegative": palette["error"],
        "ForegroundNeutral": palette["warning"],
        "ForegroundNormal": palette["text"],
        "ForegroundPositive": palette["success"],
        "ForegroundVisited": palette["accent_ink"],
    }
    backgrounds = {
        "View": ("surface_0", "surface_1"),
        "Window": ("surface_0", "surface_1"),
        "Button": ("surface_1", "surface_2"),
        "Header": ("surface_1", "surface_2"),
        "Tooltip": ("surface_2", "surface_3"),
        "Complementary": ("surface_0", "surface_1"),
    }
    sections: dict[str, dict[str, str]] = {}
    for section, (normal, alternate) in backgrounds.items():
        values = {
            "BackgroundAlternate": _rgb(palette[alternate]),
            "BackgroundNormal": _rgb(palette[normal]),
        }
        for key, value in semantic.items():
            if section == "Tooltip" and key.startswith("Foreground"):
                value = _ensure_contrast(value, (palette[normal], palette[alternate]))
            values[key] = _rgb(value)
        sections[f"Colors:{section}"] = values
    selection = {"BackgroundAlternate": _rgb(palette["accent"]),
                 "BackgroundNormal": _rgb(palette["accent"])}
    for key, value in semantic.items():
        selection[key] = _rgb(on_accent if key.startswith("Foreground") else value)
    sections["Colors:Selection"] = selection
    return sections


_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\]\r\n]+)\]\s*(?:[;#].*)?(?:\r?\n)?\Z")


def _merge_kdeglobals(original: str, palette: Mapping[str, str] | None, icon_theme: str | None) -> str:
    sections = _kde_sections(palette) if palette is not None else {}
    if palette is not None:
        sections["General"] = {"AccentColor": _rgb(palette["accent"])}
    if icon_theme is not None:
        sections["Icons"] = {"Theme": icon_theme}
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines(keepends=True)

    for section, updates in sections.items():
        headers: list[int] = []
        for index, line in enumerate(lines):
            match = _SECTION_HEADER_RE.fullmatch(line)
            if match and match.group(1).strip() == section:
                headers.append(index)
        if len(headers) > 1:
            raise ValueError("kdeglobals-duplicate-section")
        if not headers:
            if lines and not lines[-1].endswith(("\n", "\r")):
                lines[-1] += newline
            if lines and lines[-1].strip():
                lines.append(newline)
            lines.append(f"[{section}]{newline}")
            lines.extend(f"{key}={value}{newline}" for key, value in updates.items())
            continue

        start = headers[0]
        stop = next((index for index in range(start + 1, len(lines))
                     if _SECTION_HEADER_RE.fullmatch(lines[index])), len(lines))
        keys = set(updates)
        body: list[str] = []
        for line in lines[start + 1:stop]:
            stripped = line.lstrip()
            if stripped.startswith(("#", ";")) or "=" not in stripped:
                body.append(line)
                continue
            key = stripped.split("=", 1)[0].strip()
            if key not in keys:
                body.append(line)
        if body and not body[-1].endswith(("\n", "\r")):
            body[-1] += newline
        insert_at = len(body)
        while insert_at and not body[insert_at - 1].strip():
            insert_at -= 1
        body[insert_at:insert_at] = [f"{key}={value}{newline}" for key, value in updates.items()]
        lines[start + 1:stop] = body
    return "".join(lines)


def _palette_for(pack: Mapping[str, Any], theme_color: str | None) -> dict[str, str]:
    palette = dict(pack["palette"])
    if theme_color is not None:
        palette["accent"] = theme_color
    surfaces = tuple(palette[key] for key in _BASE_SURFACES)
    for key in _INK_KEYS:
        palette[key] = _ensure_contrast(palette[key], surfaces)
    palette["accent_ink"] = _ensure_contrast(palette["accent"], surfaces)
    return palette


def _state_bytes(state: Mapping[str, Any]) -> bytes:
    return (json.dumps(dict(state), ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _write_edit(path: Path, data: bytes) -> dict[str, Any]:
    edit: dict[str, Any] = {"path": path, "candidate": data, "mode": 0o644}
    if os.geteuid() == 0:
        edit["owner"] = (OWNER, OWNER)
    return edit


def _css_lines(prefix: str, values: Mapping[str, str]) -> str:
    return "".join(f"@define-color {prefix}{name} {value};\n" for name, value in values.items())


def _merge_gtk_css(path: Path, colors: bytes) -> bytes:
    begin = b"/* homeserver-theme-begin */"
    end = b"/* homeserver-theme-end */"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        original = b""
    else:
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError("gtk-css-not-regular-file")
            original = handle.read()
    begins = list(re.finditer(rb"(?m)^/\* homeserver-theme-begin \*/\r?$", original))
    ends = list(re.finditer(rb"(?m)^/\* homeserver-theme-end \*/\r?$", original))
    if len(begins) != len(ends) or len(begins) > 1:
        raise ValueError("gtk-css-theme-block-invalid")
    block = begin + b"\n" + colors + end
    if begins:
        start = begins[0].start()
        stop = ends[0].start()
        if stop < start:
            raise ValueError("gtk-css-theme-block-invalid")
        return original[:start] + block + original[ends[0].end():]
    separator = b"" if not original or original.endswith(b"\n") else b"\n"
    return original + separator + block + b"\n"


def _sway_colors(palette: Mapping[str, str]) -> list[str]:
    on_error = _on_color(palette["error"], palette)
    return [
        f"client.focused {palette['accent']} {palette['surface_2']} {palette['text']} {palette['accent']} {palette['accent']}",
        f"client.focused_inactive {palette['surface_3']} {palette['surface_1']} {palette['text_secondary']} {palette['surface_3']} {palette['surface_3']}",
        f"client.unfocused {palette['surface_1']} {palette['surface_0']} {palette['text_secondary']} {palette['surface_1']} {palette['surface_1']}",
        f"client.urgent {palette['error']} {palette['error']} {on_error} {palette['error']} {palette['error']}",
    ]


def _compile_files(state: Mapping[str, Any], palette: Mapping[str, str], icon_theme: str | None,
                   background: str, existing_kdeglobals: str) -> list[dict[str, Any]]:
    on_accent = _on_accent(palette)
    on_error = _on_color(palette["error"], palette)
    config = _config_dir()
    waybar_dir = config / "waybar"
    wofi_dir = config / "wofi"
    dunst_dir = config / "dunst/dunstrc.d"
    kitty_dir = config / "kitty"
    gtk4_dir = config / "gtk-4.0"
    gtk3_dir = config / "gtk-3.0"
    homeserver_dir = config / "homeserver"

    sway_data = ("\n".join([*_sway_colors(palette), background]) + "\n").encode("utf-8")

    waybar_data = _css_lines("bar_", {
        "bg": palette["surface_0"], "surface": palette["surface_1"],
        "surface_hover": palette["surface_2"], "on_accent": on_accent,
        "border": palette["outline"], "text": palette["text"],
        "text_muted": palette["text_secondary"], "accent": palette["accent"], "accent_ink": palette["accent_ink"],
        "success": palette["success"], "warning": palette["warning"], "error": palette["error"],
    }).encode("utf-8")
    wofi_data = _css_lines("wofi_", {
        "bg": palette["surface_0"], "surface": palette["surface_1"],
        "surface_hover": palette["surface_2"], "border": palette["outline"],
        "text": palette["text"], "text_muted": palette["text_secondary"],
        "accent": palette["accent"], "accent_ink": palette["accent_ink"], "on_accent": on_accent,
    }).encode("utf-8")
    dunst_data = (f'[global]\nframe_color = "{palette["accent"]}"\n\n'
                  f'[urgency_low]\nbackground = "{palette["surface_1"]}"\n'
                  f'foreground = "{palette["text_secondary"]}"\nframe_color = "{palette["outline"]}"\n\n'
                  f'[urgency_normal]\nbackground = "{palette["surface_2"]}"\n'
                  f'foreground = "{palette["text"]}"\nframe_color = "{palette["accent"]}"\n\n'
                  f'[urgency_critical]\nbackground = "{palette["error"]}"\n'
                  f'foreground = "{on_error}"\nframe_color = "{palette["error"]}"\n').encode("utf-8")
    kitty_data = (f"background {palette['surface_0']}\nforeground {palette['text']}\n"
                  f"cursor {palette['accent']}\ncursor_text_color {on_accent}\n"
                  f"selection_background {palette['surface_2']}\n"
                  f"selection_foreground {palette['text']}\n").encode("utf-8")
    gtk_values = {
        "accent_bg_color": palette["accent"], "accent_color": palette["accent_ink"],
        "accent_fg_color": on_accent, "window_bg_color": palette["surface_0"],
        "view_bg_color": palette["surface_0"], "card_bg_color": palette["surface_1"],
        "headerbar_bg_color": palette["surface_1"], "popover_bg_color": palette["surface_2"],
        "sidebar_bg_color": palette["surface_1"], "sidebar_fg_color": palette["text"],
        "window_fg_color": palette["text"], "view_fg_color": palette["text"],
        "card_fg_color": palette["text"], "headerbar_fg_color": palette["text"],
        "popover_fg_color": palette["text"], "theme_fg_color": palette["text"],
        "theme_bg_color": palette["surface_0"], "theme_base_color": palette["surface_1"],
        "theme_selected_bg_color": palette["accent"], "theme_selected_fg_color": on_accent,
    }
    gtk_data = _css_lines("", gtk_values).encode("utf-8")

    kdeglobals_data = _merge_kdeglobals(existing_kdeglobals, palette, icon_theme).encode("utf-8")
    state_data = _state_bytes(state)
    return [
        _write_edit(config / "sway/theme-overrides.conf", sway_data),
        _write_edit(waybar_dir / "theme-override.css", waybar_data),
        _write_edit(wofi_dir / "theme-override.css", wofi_data),
        _write_edit(dunst_dir / "90-theme.conf", dunst_data),
        _write_edit(kitty_dir / "theme-overrides.conf", kitty_data),
        _write_edit(gtk4_dir / "gtk.css", _merge_gtk_css(gtk4_dir / "gtk.css", gtk_data)),
        _write_edit(gtk3_dir / "gtk.css", _merge_gtk_css(gtk3_dir / "gtk.css", gtk_data)),
        _write_edit(config / "kdeglobals", kdeglobals_data),
        _write_edit(homeserver_dir / "appearance.json", state_data),
    ]


def _read_kdeglobals(path: Path) -> str:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return ""
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("kdeglobals-not-regular-file")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError("kdeglobals-unreadable") from error


def _owner_session_available() -> bool:
    """Only permit live desktop commands for the real owner's active session."""
    try:
        owner = pwd.getpwnam(OWNER)
        owner_home = Path(owner.pw_dir).resolve()
        selected_home = _home().resolve()
        if os.geteuid() not in (0, owner.pw_uid) or selected_home != owner_home:
            return False
        runtime = Path(f"/run/user/{owner.pw_uid}")
        runtime_info = runtime.lstat()
        bus_info = (runtime / "bus").lstat()
        return (stat.S_ISDIR(runtime_info.st_mode) and runtime_info.st_uid == owner.pw_uid
                and stat.S_ISSOCK(bus_info.st_mode) and bus_info.st_uid == owner.pw_uid)
    except (OSError, RuntimeError, KeyError):
        return False


def _session_environment() -> tuple[dict[str, str], int, int] | None:
    try:
        owner_uid, owner_gid = _owner_ids()
    except KeyError:
        return None
    if os.geteuid() not in (0, owner_uid):
        return None
    env = os.environ.copy()
    env.update({
        "HOME": str(_home()),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "XDG_RUNTIME_DIR": f"/run/user/{owner_uid}",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{owner_uid}/bus",
        "LANG": env.get("LANG", "C.UTF-8"),
        "LC_ALL": env.get("LC_ALL", "C.UTF-8"),
    })
    return env, owner_uid, owner_gid


def _session_run(argv: list[str], *, timeout: float = 5.0):
    session = _session_environment()
    if session is None:
        return None
    env, owner_uid, owner_gid = session
    options: dict[str, Any] = {}
    if os.geteuid() == 0:
        options.update(user=owner_uid, group=owner_gid, extra_groups=())
    try:
        return _nidus_run(argv, timeout=timeout, env=env, **options)
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return None


def _require_success(argv: list[str], *, timeout: float = 5.0) -> None:
    result = _session_run(argv, timeout=timeout)
    if result is None or result.returncode != 0:
        raise RuntimeError("desktop-session-command-failed: " + argv[0])


def _sway_require_success(argv: list[str]) -> None:
    result = _session_run(argv, timeout=3.0)
    if result is None or result.returncode != 0:
        raise RuntimeError("desktop-session-command-failed: swaymsg")
    try:
        responses = json.loads(result.stdout or "")
    except (TypeError, json.JSONDecodeError):
        responses = None
    if (not isinstance(responses, list) or not responses
            or any(not isinstance(row, dict) or row.get("success") is not True for row in responses)):
        raise RuntimeError("desktop-session-command-failed: swaymsg")


def _sway_image(path: str | Path) -> str:
    return f"output * bg {json.dumps(str(path), ensure_ascii=False)} fill"


def _default_sway_bg_command(palette: Mapping[str, str], color_scheme: str = "dark") -> str:
    paired = SYSTEM_WALLPAPER_DIR / f"slate-horizon-{color_scheme}.png"
    if _regular_file(paired):
        return _sway_image(paired)

    config = _config_dir() / "sway/conf.d/output.conf"
    try:
        if config.is_file():
            lines = config.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                if not re.match(r"^\s*output\s+\*\s+bg(?:\s|$)", line):
                    continue
                parts = shlex.split(line)
                if len(parts) >= 5 and (len(parts) == 5 or parts[5].startswith("#")):
                    value, mode = parts[3:5]
                    if mode in {"fill", "fit", "stretch", "center", "tile"} and Path(value).is_file():
                        return f"output * bg {json.dumps(value, ensure_ascii=False)} {mode}"
                    if mode == "solid_color" and HEX_COLOR_RE.fullmatch(value):
                        return f"output * bg {value} solid_color"
                break
    except (OSError, UnicodeError, ValueError):
        pass

    default = SYSTEM_WALLPAPER_DIR / "homeserver-01.png"
    try:
        if default.is_file():
            return f"output * bg {json.dumps(str(default), ensure_ascii=False)} fill"
    except OSError:
        pass
    return f"output * bg {palette['surface_0']} solid_color"


def _background(state: Mapping[str, Any], palette: Mapping[str, str], scheme: str) -> str:
    wallpaper = state["wallpaper"]
    return _sway_image(wallpaper) if wallpaper is not None else _default_sway_bg_command(palette, scheme)


def _paired_wallpaper(wallpaper: str, scheme: str, available: set[str]) -> str:
    path = Path(wallpaper)
    if path.parent != SYSTEM_WALLPAPER_DIR.absolute():
        return wallpaper
    stem, sep, variant = path.stem.rpartition("-")
    if stem and sep and variant in {"dark", "light"}:
        counterpart = str(path.with_name(f"{stem}-{scheme}{path.suffix}"))
        if counterpart in available:
            return counterpart
    return wallpaper


def _sway_apply(palette: Mapping[str, str], background: str | None) -> None:
    try:
        from agathodaimon.settings import _sway
        selected = _sway.select_backend()
    except (ImportError, OSError, KeyError, ValueError):
        return
    if not selected:
        return
    commands = _sway_colors(palette)
    if background is not None:
        commands.append(background)
    _sway_require_success(["swaymsg", "-s", str(selected["socket"]), "; ".join(commands)])


def _gsettings(action: str, key: str, commands: list[dict[str, Any]], value: str | None = None) -> str:
    argv = ["gsettings", action, _GSETTINGS_SCHEMA, key]
    if value is not None:
        argv.append(value)
    result = _session_run(argv)
    commands.append({"argv": argv, "returncode": result.returncode if result is not None else None})
    if result is None or result.returncode != 0:
        raise RuntimeError(f"desktop-session-command-failed: gsettings {action} {key}")
    return (result.stdout or "").strip()


def _gsettings_get(key: str, commands: list[dict[str, Any]]) -> str:
    try:
        value = ast.literal_eval(_gsettings("get", key, commands))
    except (ValueError, SyntaxError) as error:
        raise RuntimeError(f"desktop-session-readback-invalid: {key}") from error
    if not isinstance(value, str):
        raise RuntimeError(f"desktop-session-readback-invalid: {key}")
    return value


def _gsettings_set(key: str, value: str, commands: list[dict[str, Any]]) -> None:
    _gsettings("set", key, commands, repr(value))
    if _gsettings_get(key, commands) != value:
        raise RuntimeError(f"desktop-session-readback-mismatch: {key}")


def _kde_icon_theme(contents: str) -> str:
    in_icons = False
    for line in contents.splitlines():
        section = _SECTION_HEADER_RE.fullmatch(line)
        if section:
            in_icons = section[1].strip() == "Icons"
        elif in_icons:
            key, sep, value = line.partition("=")
            if sep and key.strip() == "Theme":
                return value.strip()
    return ""


def _session_apply(palette: Mapping[str, str], background: str | None) -> None:
    _sway_apply(palette, background)

    # Reload Dunst only when its owner-session control socket answers.
    probe = _session_run(["dunstctl", "is-paused"], timeout=3.0)
    if probe is not None and probe.returncode == 0:
        _require_success(["dunstctl", "reload"], timeout=3.0)

    # Kitty's remote control is opt-in by the conventional socket's presence.
    try:
        kitty_socket = Path("/tmp/kitty").lstat()
    except OSError:
        kitty_socket = None
    if kitty_socket is not None and stat.S_ISSOCK(kitty_socket.st_mode):
        if os.geteuid() == 0:
            try:
                owner_uid, _owner_gid = _owner_ids()
            except KeyError:
                owner_uid = -1
            if kitty_socket.st_uid != owner_uid:
                kitty_socket = None
        if kitty_socket is not None:
            foreground = palette["text"]
            _require_success([
                "kitty", "@", "--to", "unix:/tmp/kitty", "set-colors", "-a",
                f"background={palette['surface_0']}", f"foreground={foreground}",
                f"cursor={palette['accent']}", f"cursor_text_color={_on_accent(palette)}",
                f"selection_background={palette['surface_2']}",
                f"selection_foreground={foreground}",
            ], timeout=5.0)

    _notify_kde()


def _notify_kde() -> None:
    """Best-effort owner-session notification after the unmanaged kdeglobals write."""
    if not _owner_session_available():
        return
    if shutil.which("dbus-send", path="/usr/local/bin:/usr/bin:/bin") is None:
        return
    _session_run([
        "dbus-send", "--session", "--type=signal", "--dest=org.kde.kconfig.notify",
        "/KConfig", "org.kde.kconfig.notify.ConfigChanged", "string:kdeglobals",
    ], timeout=3.0)


def _apply_icon_only(icon_theme: str) -> None:
    config = _config_dir()
    _ensure_directories([config])
    path = config / "kdeglobals"
    original = _read_kdeglobals(path)
    candidate = _merge_kdeglobals(original, None, icon_theme).encode("utf-8")
    _nidus_write([_write_edit(path, candidate)], reload=_notify_kde)


def sync_icon_theme(icon_theme: str | None) -> None:
    """Synchronize only KDE's ``[Icons] Theme`` without recompiling the theme."""
    if icon_theme is None:
        return
    if not isinstance(icon_theme, str) or not ICON_THEME_RE.fullmatch(icon_theme):
        raise ValueError("invalid:icon_theme")
    _apply_icon_only(icon_theme)


def apply(changes: dict[str, Any], icon_theme: str | None = None, *,
          write_result: dict[str, Any] | None = None,
          commands: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Serialize coordinated appearance changes for this owner home."""
    fd = os.open(_home(), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with flock_fd(fd):
            return _apply(changes, icon_theme, write_result, commands)
    finally:
        os.close(fd)


def _apply(changes: dict[str, Any], icon_theme: str | None,
           write_result: dict[str, Any] | None, commands: list[dict[str, Any]] | None) -> dict[str, Any]:
    if not isinstance(changes, dict):
        raise ValueError("invalid:theme")
    if icon_theme is not None and (
        not isinstance(icon_theme, str) or not ICON_THEME_RE.fullmatch(icon_theme)
    ):
        raise ValueError("invalid:icon_theme")

    known = {key: changes[key] for key in ("color_scheme", "theme", "theme_color", "wallpaper") if key in changes}
    if not known:
        if icon_theme is not None:
            sync_icon_theme(icon_theme)
        return load_state()

    available_themes = themes()
    current = load_state()
    next_state = dict(current)
    requested_scheme = known.get("color_scheme")
    if "color_scheme" in known and (not isinstance(requested_scheme, str) or requested_scheme not in _BUILTIN_THEMES):
        raise ValueError("invalid:color_scheme:type")
    if "theme" in known:
        value = known["theme"]
        if not isinstance(value, str) or value not in available_themes:
            raise ValueError("invalid:theme")
        next_state["theme"] = value
    elif requested_scheme is not None:
        next_state["theme"] = _BUILTIN_THEMES[requested_scheme]["id"]
    if "theme_color" in known:
        next_state["theme_color"] = _valid_theme_color(known["theme_color"])

    pack = available_themes[next_state["theme"]]
    previous_pack = available_themes[current["theme"]]
    scheme, previous_scheme = pack["color_scheme"], previous_pack["color_scheme"]
    if requested_scheme is not None and requested_scheme != scheme:
        raise ValueError("invalid:theme:color-scheme-mismatch")
    if "wallpaper" in known:
        next_state["wallpaper"] = _valid_wallpaper(known["wallpaper"], set(wallpapers()))
    elif scheme != previous_scheme and current["wallpaper"] is not None:
        next_state["wallpaper"] = _paired_wallpaper(current["wallpaper"], scheme, set(wallpapers()))

    config = _config_dir()
    existing_kdeglobals = _read_kdeglobals(config / "kdeglobals")
    live = _owner_session_available()
    has_gsettings = live and shutil.which("gsettings", path="/usr/local/bin:/usr/bin:/bin") is not None
    trace = commands if commands is not None else []
    previous_settings = {}
    if has_gsettings:
        previous_settings = {key: _gsettings_get(key, trace) for key in ("color-scheme", "icon-theme")}
    elif live and ("color_scheme" in known or icon_theme is not None):
        raise ValueError("unsupported:color_scheme" if "color_scheme" in known else "unsupported:icon_theme")
    current_icon = previous_settings.get("icon-theme", _kde_icon_theme(existing_kdeglobals))
    if icon_theme is None:
        icon_theme = ("breeze-dark" if scheme == "dark" else "breeze") if current_icon in _DEFAULT_ICONS else None

    palette = _palette_for(pack, next_state["theme_color"])
    background = _background(next_state, palette, scheme)
    old_palette = _palette_for(previous_pack, current["theme_color"])
    old_background = _background(current, old_palette, previous_scheme)
    output_dirs = [
        _theme_dir(), _wallpaper_dir(), config / "sway", config / "waybar", config / "wofi",
        config / "dunst/dunstrc.d", config / "kitty", config / "gtk-4.0", config / "gtk-3.0",
        config / "homeserver",
    ]
    _ensure_directories(output_dirs)
    edits = _compile_files(next_state, palette, icon_theme, background, existing_kdeglobals)
    attempted_settings = []
    live_background = background if next_state["wallpaper"] is None or "wallpaper" in known or background != old_background else None
    session_attempted = False

    def update_session() -> None:
        nonlocal session_attempted
        for key, value in (("color-scheme", f"prefer-{scheme}"), ("icon-theme", icon_theme)):
            if key in previous_settings and value is not None and value != previous_settings[key]:
                attempted_settings.append(key)
                _gsettings_set(key, value, trace)
        if live:
            session_attempted = True
            _session_apply(palette, live_background)

    try:
        # Readback runs even if the files were already current but the session drifted.
        result = _nidus_write(edits, readback=update_session)
    except WriteError as error:
        restore_errors = list(error.restore_errors)
        for key in reversed(attempted_settings):
            try:
                _gsettings_set(key, previous_settings[key], trace)
            except RuntimeError as restore_error:
                restore_errors.append(restore_error)
        if session_attempted:
            try:
                _session_apply(old_palette, old_background if live_background is not None else None)
            except Exception as restore_error:
                restore_errors.append(restore_error)
        if restore_errors:
            raise WriteError(error.cause, error.parts, restore_errors) from error
        raise
    if write_result is not None:
        write_result.update(result, changed=result["changed"] or bool(attempted_settings))
    return {**next_state, "color_scheme": scheme}
