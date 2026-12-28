"""Live, read-only choices for the settings fields that have a known set."""
from __future__ import annotations

import configparser
import json
import re
from collections.abc import Mapping
from pathlib import Path

from agathodaimon import _seat
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.unit import systemctl
from agathodaimon.settings import _shared


def _choices(items):
    return [{"value": value, "label": label} for value, label in items if value and label]


_POWER_PROFILE_LABELS = {"power-saver": "Power saver", "balanced": "Balanced", "performance": "Performance"}


def power_profiles() -> tuple[str | None, list[dict[str, str | bool]]]:
    # Do not start a stopped service just by opening Settings.
    active = systemctl("is-active", "--quiet", "power-profiles-daemon.service", runner=_shared.run_command)
    if active.returncode != 0:
        return None, []
    listed, text, _ = _shared.command(["powerprofilesctl", "list"])
    names = dict.fromkeys(re.findall(r"(?m)^[ \t]*\*?[ \t]*([a-z][a-z0-9-]*):[ \t]*$", text)) if listed else {}
    if not names:
        return None, []
    got, current, _ = _shared.command(["powerprofilesctl", "get"])
    if not got or current not in names:
        return None, []
    platform = (Path("/sys/firmware/acpi/platform_profile").is_file()
                or any(Path("/sys/class/platform-profile").glob("*/profile")))
    choices = _choices((name, _POWER_PROFILE_LABELS.get(name, name.replace("-", " ").capitalize()))
                       for name in names)
    if not platform:
        for choice in choices:
            # The door preserves extra properties of an accepted choice.
            choice["cpu_only"] = True
    return current, choices


def lid_actions() -> list[dict[str, str]]:
    seat = _seat.read_intent_seat(appliance_runtime_path("seats"), "settings/energy/set")
    if seat is None:
        return []
    try:
        rows = seat["payload"]["fields"]["lid_action"]["options"]
    except (TypeError, KeyError):
        return []
    if not isinstance(rows, list):
        return []
    keys = ("value", "label", "meaning")
    return [{key: row[key] for key in keys} for row in rows
            if isinstance(row, dict) and all(isinstance(row.get(key), str) and row[key].strip() for key in keys)]


def _sound(devices):
    ok, text, _ = _shared.command(["pactl", "-f", "json", "list", devices])
    if ok:
        try:
            data = json.loads(text)
            if not isinstance(data, list):
                raise ValueError("not a list")
            return _choices((item.get("name"), item.get("description") or item.get("name"))
                            for item in data if isinstance(item, dict)
                            and not (devices == "sources" and
                                     (item.get("monitor_source") or item.get("monitor_of_sink_name") or
                                      (isinstance(item.get("name"), str) and item["name"].endswith(".monitor")))))
        except (ValueError, TypeError):
            pass
    ok, text, _ = _shared.command(["pactl", "list", devices])
    if not ok:
        return []
    result = []
    for block in re.split(r"(?m)^(?:Sink|Source) #\d+\s*$", text):
        name = re.search(r"(?m)^\s*Name:\s*(.+?)\s*$", block)
        description = re.search(r"(?m)^\s*Description:\s*(.+?)\s*$", block)
        monitor = re.search(r"(?m)^\s*Monitor of Sink:\s*(.+?)\s*$", block)
        if name and not (devices == "sources" and
                         (name.group(1).endswith(".monitor") or
                          (monitor and monitor.group(1).lower() not in {"n/a", "none"}))):
            result.append((name.group(1), description.group(1) if description else name.group(1)))
    return _choices(result)


def _card_profiles():
    card_name, _active = _shared._default_card()
    if not card_name:
        return []
    ok, text, _ = _shared.command(["pactl", "-f", "json", "list", "cards"])
    if not ok:
        return []
    cards = json.loads(text)
    if not isinstance(cards, list):
        return []
    card = next((item for item in cards if isinstance(item, dict) and item.get("name") == card_name), None)
    if not isinstance(card, dict):
        return []
    profiles = card.get("profiles")
    if isinstance(profiles, dict):
        profiles = [dict(profile, name=name) for name, profile in profiles.items() if isinstance(profile, dict)]
    if not isinstance(profiles, list):
        return []
    rows = ((item.get("name"), item.get("description") or item.get("name"))
            for item in profiles if isinstance(item, dict) and item.get("available") is not False
            and item.get("available") != "no")
    return _choices(rows)


def _fonts(current_values):
    ok, text, _ = _shared.command(["fc-list", "-f", "%{family[0]}\n"])
    if not ok:
        return []
    current = (current_values or {}).get("font")
    match = re.search(r"\s+(\d+(?:\.\d+)?)$", current) if isinstance(current, str) else None
    size = match.group(1) if match else "11"
    unique = {}
    for line in text.splitlines():
        family = line.strip()
        if family:
            unique.setdefault(family.casefold(), family)
    return _choices((f"{family} {size}", family)
                    for family in sorted(unique.values(), key=str.casefold))


def _appearance_themes():
    from agathodaimon.settings.appearance import _theme_compile

    packs = _theme_compile.themes()
    if not isinstance(packs, Mapping):
        return []
    rows = []
    for ident, pack in packs.items():
        if not isinstance(ident, str) or not ident:
            continue
        name = pack.get("name") if isinstance(pack, Mapping) else None
        rows.append((ident, name.strip() if isinstance(name, str) and name.strip() else ident))
    return _choices(sorted(rows, key=lambda row: (row[1].casefold(), row[0])))


def _wallpapers(current_values=None):
    from agathodaimon.settings.appearance import _theme_compile

    scheme = (current_values or {}).get('color_scheme')
    if scheme not in ('dark', 'light'):
        scheme = 'dark'
    paths = _theme_compile.wallpapers()
    if not isinstance(paths, (list, tuple)):
        return []
    available = {str(item) for item in paths if isinstance(item, (str, Path))}
    rows = []
    for value in available:
        path = Path(value)
        label = path.name or value
        if path.parent == _theme_compile.SYSTEM_WALLPAPER_DIR.absolute():
            base, _, variant = path.stem.rpartition('-')
            opposite = 'light' if variant == 'dark' else 'dark'
            paired = _theme_compile._paired_wallpaper(value, opposite, available) != value
            if paired and variant != scheme:
                continue
            label = (base if paired else path.stem).replace('-', ' ').title()
        rows.append((value, label))
    return _choices(sorted(rows, key=lambda row: (row[1].casefold(), row[0])))


def _appearance_wallpapers(current_values):
    from agathodaimon.settings.appearance import _theme_compile

    # The legacy read field reports GSettings, which can drift from the theme pack.
    # Use the same polarity as load_state() for the wallpaper choice values.
    values = current_values or {}
    theme = values.get('theme')
    pack = _theme_compile.themes().get(theme) if isinstance(theme, str) else None
    return _wallpapers({**values, 'color_scheme': pack['color_scheme']} if pack else values)


def _keyboard():
    text = Path('/usr/share/X11/xkb/rules/evdev.lst').read_text(encoding='utf-8')
    active = False
    result = []
    for line in text.splitlines():
        if line.startswith('!'):
            if active:
                break
            active = line.strip() == '! layout'
        elif active:
            parts = line.split(None, 1)
            if len(parts) == 2:
                result.append((parts[0], parts[1]))
    return _choices(result)


def _keyboard_variants(layout):
    active_layout = (layout or "us").split(",")[0].strip()
    result = [{"value": "", "label": "Default"}]
    try:
        lines = Path('/usr/share/X11/xkb/rules/evdev.lst').read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError):
        return result
    active = False
    for line in lines:
        if line.startswith('!'):
            if active:
                break
            active = line.strip() == '! variant'
        elif active:
            match = re.match(r'^\s*(\S+)\s+([^:]+):\s*(.+?)\s*$', line)
            if match and match.group(2).strip() == active_layout:
                result.append({"value": match.group(1), "label": match.group(3)})
    return result


def _caps_lock_behaviors():
    return _choices((("default", "Default (Caps Lock)"), ("escape", "Escape"),
                     ("swapescape", "Swap with Escape"), ("ctrl", "Ctrl"),
                     ("swapctrl", "Swap with Ctrl"), ("disabled", "Disabled")))


def _locales():
    ok, text, _ = _shared.command(['locale', '-a'])
    if not ok:
        return []
    result = []
    for raw in text.splitlines():
        match = re.fullmatch(r'([A-Za-z0-9_+-]+)\.(?:utf-?8)(@[A-Za-z0-9_-]+)?', raw, re.I)
        if not match:
            continue
        name, modifier = match.group(1), match.group(2) or ''
        value = name + '.UTF-8' + modifier
        label = value
        try:
            source = (Path('/usr/share/i18n/locales') / (name + modifier)).read_text(encoding='utf-8')
            section = re.search(r'(?ms)^LC_IDENTIFICATION\s*$\n(.*?)^END LC_IDENTIFICATION\s*$', source)
            title = re.search(r'(?m)^\s*title\s+"([^"]+)"', section.group(1)) if section else None
            if title:
                label = title.group(1)
        except (OSError, UnicodeError):
            pass
        result.append((value, label))
    return _choices(result)


def _ini(path, section):
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read(path, encoding='utf-8')
    return parser[section] if parser.has_section(section) else {}


def _themes():
    icons, cursors, seen = [], [], set()
    for root in (_shared.home() / '.local/share/icons', Path('/usr/share/icons')):
        if not root.is_dir():
            continue
        for path in sorted(root.iterdir()):
            if not path.is_dir() or path.name in seen:
                continue
            seen.add(path.name)
            try:
                theme = _ini(path / 'index.theme', 'Icon Theme')
                label = theme.get('Name', path.name) or path.name
                if theme.get('Directories', '').strip():
                    icons.append((path.name, label))
                if (path / 'cursors').is_dir():
                    cursors.append((path.name, label))
            except (OSError, UnicodeError, configparser.Error):
                if (path / 'cursors').is_dir():
                    cursors.append((path.name, path.name))
    return {'icon_theme': _choices(icons), 'cursor_theme': _choices(cursors)}


def _timezones():
    ok, text, _ = _shared.command(['timedatectl', 'list-timezones'])
    return _choices((zone, zone.replace('_', ' ')) for zone in text.splitlines()) if ok else []


def options(kind, *, current_values=None):
    """Failures and empty enumerations leave the relevant field absent."""
    if kind == "sound":
        from agathodaimon.settings import _cmd
        if _cmd.pipewire_available():
            data = _cmd.pipewire_dump()
            result = {}
            for field, media_class in (("output_device", "Audio/Sink"), ("input_device", "Audio/Source")):
                props = [_cmd.pipewire_props(node) for node in _cmd.pipewire_nodes(data, media_class)]
                result[field] = _choices((p.get("node.name"), p.get("node.description") or p.get("node.nick") or p.get("node.name"))
                                         for p in props if isinstance(p.get("node.name"), str)
                                         and not (field == "input_device" and p["node.name"].endswith(".monitor")))
            card = _cmd.pipewire_card(data, _cmd.pipewire_default(data, "sink"))
            result["card_profile"] = _choices((p.get("name"), p.get("description") or p.get("name"))
                                               for p in _cmd.pipewire_profiles(card, "EnumProfile")
                                               if p.get("available") is not False and p.get("available") != "no")
            return {field: entries for field, entries in result.items() if entries}
    readers = {
        'sound': {'output_device': lambda: _sound('sinks'), 'input_device': lambda: _sound('sources'),
                  'card_profile': _card_profiles},
        'keyboard': {'keyboard_layout': _keyboard,
                     'keyboard_variant': lambda: _keyboard_variants((current_values or {}).get('keyboard_layout')),
                     'caps_lock_behavior': _caps_lock_behaviors},
        'region': {'locale': _locales},
        'datetime': {'timezone': _timezones,
                     'time_format': lambda: _choices((('24h', '24-hour'), ('12h', '12-hour')))},
    }
    result = {}
    if kind == 'appearance':
        try:
            result = _themes()
        except Exception:
            result = {}
        for field, reader in {'theme': _appearance_themes,
                              'wallpaper': lambda: _appearance_wallpapers(current_values)}.items():
            try:
                result[field] = reader()
            except Exception:
                continue
        try:
            result['font'] = _fonts(current_values)
        except Exception:
            pass
    else:
        for field, reader in readers.get(kind, {}).items():
            try:
                result[field] = reader()
            except Exception:
                continue
    return {field: entries for field, entries in result.items() if entries}
