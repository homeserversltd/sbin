"""Read-only view of the font families Fontconfig finds on this device."""
from __future__ import annotations

import threading
from pathlib import Path

from . import _common
from agathodaimon.gui.plugs._common import _page

PLUG = {"id": "fonts", "title": "Fonts", "icon": "preferences-desktop-font-symbolic", "order": 45, "parent": None}

FontGroups = dict[Path, dict[str, tuple[set[str], set[Path]]]]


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
    roots = _font_roots(Path(GLib.get_user_data_dir()))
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
                for family in sorted(groups[root], key=lambda name: (name.casefold(), name)):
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
                    if row.get_index() == 0:
                        # The shell should enter the first row, not the group's list box.
                        row.get_parent().set_focusable(False)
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
