"""Read-only view of the font families Fontconfig finds on this device."""
from __future__ import annotations

import threading
import re
from pathlib import Path

from . import _common
from agathodaimon.gui.plugs._common import _page

PLUG = {"id": "fonts", "title": "Fonts", "icon": "preferences-desktop-font-symbolic", "order": 45, "parent": None}

FontGroups = dict[Path, dict[str, tuple[set[str], set[Path]]]]


def _family_rows(names):
    """Return (label, members) in display order; an empty tuple is a plain row."""
    groups = {}
    for name in names:
        words = name.split()
        key = ("nerd",) if re.search(r"\bNerd\s+Font\b", name, re.IGNORECASE) else ("name", words[0].casefold() if words else "")
        groups.setdefault(key, []).append(name)
    rows = []
    for key, members in groups.items():
        members.sort(key=lambda name: (name.casefold(), name))
        if len(members) < 3:
            rows.extend((name, ()) for name in members)
            continue
        if key == ("nerd",):
            label = "Nerd Fonts"
        else:
            split = [name.split() for name in members]
            shared = []
            for words in zip(*split):
                if len({word.casefold() for word in words}) != 1:
                    break
                shared.append(words[0])
            label = " ".join(shared) or split[0][0]
        rows.append((label, tuple(members)))
    return sorted(rows, key=lambda row: (row[0].casefold(), row[0]))


def _font_roots(data_home: Path) -> dict[Path, str]:
    home = Path.home()
    roots = {
        Path("/usr/share/fonts"): "System fonts",
        Path("/usr/local/share/fonts"): "Added fonts",
        home / ".local/share/fonts": "Your fonts",
    }
    for root in (data_home / "fonts", home / ".fonts"):
        roots.setdefault(root, f"Your fonts ({root})")
    return roots


def _fetch_font_groups() -> FontGroups | None:
    try:
        reply = _common._settings_request(
            "/api/v1/settings/installed-fonts/read-the-installed-font-families-with-their-styles-and-folders-by-fontconfig", {})
        if not _common._receipt_ok(reply) or not isinstance(reply.get("groups"), dict):
            return None
        return {
            Path(root): {
                family: (set(info.get("styles") or ()),
                         {Path(folder) for folder in (info.get("folders") or ())})
                for family, info in families.items()
            }
            for root, families in reply["groups"].items()
        }
    except (RuntimeError, TypeError, ValueError, AttributeError):
        return None


def build_widget():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GLib, Gtk

    page = _page(Adw, PLUG)
    data_home = Path(GLib.get_user_data_dir())
    roots = _font_roots(data_home)
    folder = data_home / "fonts"
    try:
        folder_text = str(Path("~") / folder.relative_to(Path.home()))
    except ValueError:
        folder_text = str(folder)
    banner_group = Adw.PreferencesGroup()
    banner = Adw.Banner(title=f"To add a font, copy its .ttf or .otf file into {folder_text}. It shows up here under Your fonts the next time you open this page.", revealed=True, use_markup=False)
    banner_group.add(banner)
    page.add(banner_group)
    status = Adw.PreferencesGroup()
    status_row = Adw.ActionRow(title="Reading installed fonts…", activatable=False, focusable=False)
    status.add(status_row)
    page.add(status)

    def finish(groups: FontGroups | None) -> bool:
        if page.get_root() is None:
            return GLib.SOURCE_REMOVE
        if groups is None:
            status_row.set_title("This device couldn’t list its installed fonts.")
        elif not groups:
            status_row.set_title("No installed fonts found.")
        else:
            page.remove(status)
            system = Path("/usr/share/fonts")
            added = Path("/usr/local/share/fonts")
            owner_roots = [root for root in roots if root not in (system, added)]
            ordered = (*owner_roots, added, *sorted(groups.keys() - roots.keys()), system)
            for root in ordered:
                if root not in groups:
                    continue
                group = Adw.PreferencesGroup(title=roots.get(root, str(root)))

                def add_family(family, visible=True):
                    styles, folders = groups[root][family]
                    row = Adw.ActionRow(
                        title=family, subtitle="\n".join(str(folder) for folder in sorted(folders)),
                        use_markup=False, activatable=False, focusable=True,
                    )
                    count = len(styles)
                    description = f"{count} {'style' if count == 1 else 'styles'}" if count else "0 named styles"
                    label = Gtk.Label(label=description)
                    label.add_css_class("dim-label")
                    row.add_suffix(label)
                    group.add(row)
                    row.set_visible(visible)
                    if row.get_index() == 0:
                        # The shell should enter the first row, not the group's list box.
                        row.get_parent().set_focusable(False)
                    return row

                for title, members in _family_rows(groups[root]):
                    if not members:
                        add_family(title)
                        continue
                    header = Adw.ActionRow(title=title, use_markup=False, activatable=True, focusable=True)
                    label = Gtk.Label(label=f"{len(members)} families")
                    label.add_css_class("dim-label")
                    header.add_suffix(label)
                    chevron = Gtk.Image.new_from_icon_name("pan-down-symbolic")
                    header.add_suffix(chevron)
                    group.add(header)
                    if header.get_index() == 0:
                        header.get_parent().set_focusable(False)
                    children = [add_family(member, False) for member in members]

                    def toggle(_row, children=children, chevron=chevron):
                        opened = not children[0].get_visible()
                        for child in children:
                            child.set_visible(opened)
                        chevron.set_from_icon_name("pan-up-symbolic" if opened else "pan-down-symbolic")

                    header.connect("activated", toggle)
                page.add(group)
        return GLib.SOURCE_REMOVE

    def read() -> None:
        groups = _fetch_font_groups()
        GLib.idle_add(finish, groups)

    def on_map(widget) -> None:
        widget.disconnect(map_handler)
        threading.Thread(target=read, daemon=True).start()

    map_handler = page.connect("map", on_map)
    return page
