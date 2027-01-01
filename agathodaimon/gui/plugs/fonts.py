"""Installed font families and the interface font selection."""
from __future__ import annotations

import re
from pathlib import Path

from . import _common
from ._attendance import ATTENDANCE_REFUSALS, GATE
from agathodaimon.gui.plugs._common import _page

PLUG = {"id": "fonts", "title": "Fonts", "icon": "preferences-desktop-font-symbolic", "order": 45, "parent": None}

FontGroups = dict[Path, dict[str, tuple[set[str], set[Path]]]]

_CORE_NOTO = {
    "Noto Sans", "Noto Serif", "Noto Sans Mono", "Noto Color Emoji",
    "Noto Sans Display", "Noto Serif Display", "Noto Sans Symbols",
    "Noto Sans Symbols 2", "Noto Sans Math", "Noto Music",
}
_URW = {
    "C059", "D050000L", "Nimbus Mono PS", "Nimbus Roman", "Nimbus Sans",
    "Nimbus Sans Narrow", "P052", "Standard Symbols PS", "URW Bookman",
    "URW Gothic", "Z003",
}
_ALIASES = {
    "C059": "Century Schoolbook", "D050000L": "Dingbats",
    "P052": "Palatino", "Z003": "Zapf Chancery",
}


def _parse_interface_font(raw: object) -> tuple[str | None, str]:
    if not isinstance(raw, str) or not raw.strip():
        return None, "11"
    text = raw.strip()
    match = re.search(r"\s+(\d+(?:\.\d+)?)$", text)
    return (text[:match.start()], match.group(1)) if match else (text, "11")


def _display_family_name(family: str) -> str:
    alias = _ALIASES.get(family)
    return f"{family} ({alias})" if alias else family


def _family_rows(names, folders_by_family=None):
    """Return (label, members) in display order; an empty tuple is a plain row."""
    groups = {}
    language = []
    printing = []
    folders_by_family = folders_by_family or {}
    for name in names:
        folders = folders_by_family.get(name, ())
        if name in _URW or name.startswith("Nimbus ") or any("urw-base35" in Path(folder).parts for folder in folders):
            printing.append(name)
        elif name.startswith("Noto ") and name not in _CORE_NOTO:
            language.append(name)
        else:
            words = name.split()
            if name in _CORE_NOTO:
                key = ("noto",)
            elif re.search(r"\bNerd\s+Font\b", name, re.IGNORECASE):
                key = ("nerd",)
            else:
                key = ("name", words[0].casefold() if words else "")
            groups.setdefault(key, []).append(name)
    rows = []
    order = lambda name: (name.casefold(), name)
    for key, members in groups.items():
        members.sort(key=order)
        if len(members) < 3:
            rows.extend((name, ()) for name in members)
            continue
        if key == ("nerd",):
            label = "Nerd Fonts"
        elif key == ("noto",):
            label = "Noto"
        else:
            split = [name.split() for name in members]
            shared = []
            for words in zip(*split):
                if len({word.casefold() for word in words}) != 1:
                    break
                shared.append(words[0])
            label = " ".join(shared) or split[0][0]
        rows.append((label, tuple(members)))
    rows.sort(key=lambda row: order(row[0]))
    if language:
        rows.append(("Language coverage (Noto)", tuple(sorted(language, key=order))))
    if printing:
        rows.append(("Printing compatibility (URW)", tuple(sorted(printing, key=order))))
    return rows


def _font_roots(data_home: Path) -> dict[Path, str]:
    home = Path.home()
    roots = {
        data_home / "fonts": "Your fonts",
        Path("/usr/local/share/fonts"): "Added fonts",
        Path("/usr/share/fonts"): "System fonts",
    }
    for root in (home / ".local/share/fonts", home / ".fonts"):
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
    from gi.repository import Adw, Gio, GLib, Gtk, Pango

    page = _page(Adw, PLUG)
    data_home = Path(GLib.get_user_data_dir())
    roots = _font_roots(data_home)
    folder = data_home / "fonts"
    try:
        folder_text = str(Path("~") / folder.relative_to(Path.home()))
    except ValueError:
        folder_text = str(folder)
    search_group = Adw.PreferencesGroup()
    search = Gtk.SearchEntry(placeholder_text="Search fonts…", focusable=True)
    search_group.add(search)
    page.add(search_group)
    status = Adw.PreferencesGroup()
    status_row = Adw.ActionRow(title="Reading installed fonts…", activatable=False, focusable=False)
    status.add(status_row)
    status_row.get_parent().set_focusable(False)
    page.add(status)
    active = {"family": None, "size": "11"}
    badges = []
    loaded = reading = refresh_queued = saving = False

    def sync_badges():
        for family, badge in badges:
            badge.set_visible(family == active["family"])

    def finish(groups: FontGroups | None) -> None:
        nonlocal loaded
        if page.get_root() is None:
            return
        if groups is None:
            status_row.set_title("This device couldn’t list its installed fonts.")
            return
        page.remove(status)
        loaded = True

        def open_detail(family, styles, folders):
            dialog = Adw.Dialog(title=_display_family_name(family), content_width=480)
            toolbar = Adw.ToolbarView()
            toolbar.add_top_bar(Adw.HeaderBar())
            scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                        propagate_natural_height=True, max_content_height=560)
            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18,
                              margin_top=18, margin_bottom=18, margin_start=18, margin_end=18)
            specimen = Gtk.Label(label="Aa Bb Cc 123\nThe quick brown fox jumps over the lazy dog.",
                                 use_markup=False, wrap=True, xalign=0)
            attributes = Pango.AttrList()
            attributes.insert(Pango.attr_family_new(family))
            attributes.insert(Pango.attr_scale_new(1.35))
            specimen.set_attributes(attributes)
            content.append(specimen)
            details = Adw.PreferencesGroup()
            details.add(Adw.ActionRow(title="Styles", subtitle=", ".join(sorted(styles)) or "No named styles",
                                      use_markup=False))
            details.add(Adw.ActionRow(title="Location", subtitle="\n".join(str(path) for path in sorted(folders)) or "Not reported",
                                      use_markup=False, subtitle_selectable=True))
            content.append(details)
            button = Gtk.Button()
            content.append(button)
            message = Gtk.Label(label="", wrap=True, xalign=0, use_markup=False)
            message.add_css_class("dim-label")
            content.append(message)
            scroll.set_child(content)
            toolbar.set_content(scroll)
            dialog.set_child(toolbar)

            def update_button():
                is_current = family == active["family"]
                button.set_label("Current interface font" if is_current else "Use as interface font")
                button.set_sensitive(not is_current)
                if is_current:
                    button.remove_css_class("suggested-action")
                else:
                    button.add_css_class("suggested-action")

            def save(_button):
                nonlocal saving
                if reading:
                    message.set_label("Reading the current interface font… Try again in a moment.")
                    return
                if saving:
                    return
                if active["family"] is None:
                    message.set_label("Couldn’t read the current interface font. Reopen Fonts to try again.")
                    return
                if family == active["family"]:
                    update_button()
                    return
                size = active["size"]
                saving = True
                button.set_sensitive(False)
                message.set_label("Saving…")

                def work():
                    payload = {"font": f"{family} {size}"}
                    stale_attendance = GATE.attendance
                    receipt = _common._settings_request("/api/v1/settings/appearance/set", payload)
                    if (not _common._receipt_ok(receipt)
                            and _common._refusal_signal(receipt) in ATTENDANCE_REFUSALS
                            and GATE.reopen_inline(page, stale_attendance=stale_attendance)):
                        receipt = _common._settings_request("/api/v1/settings/appearance/set", payload)
                    if not _common._receipt_ok(receipt):
                        return False, None
                    readback = _common._read_settings("appearance")
                    values = readback.get("values")
                    if not _common._receipt_ok(readback) or not isinstance(values, dict):
                        return True, None
                    return True, values

                def done(result, error):
                    nonlocal saving
                    accepted, values = result if result is not None else (False, None)
                    confirmed = False
                    if values is not None:
                        read_family, read_size = _parse_interface_font(values.get("font"))
                        active.update(family=read_family, size=read_size)
                        sync_badges()
                        raw_font = values.get("font")
                        has_size = isinstance(raw_font, str) and re.search(r"\s+\d+(?:\.\d+)?\s*$", raw_font)
                        try:
                            confirmed = (bool(has_size) and read_family == family
                                         and float(read_size) == float(size)
                                         and (values.get("font_size") is None
                                              or float(values["font_size"]) == float(size)))
                        except (TypeError, ValueError):
                            confirmed = False
                    update_button()
                    message.set_label("Saved" if confirmed else
                                      "Couldn’t confirm this change." if accepted or error else
                                      "This font couldn’t be saved.")
                    saving = False
                    resume_refresh()
                    return GLib.SOURCE_REMOVE

                _common._background(GLib, work, done)

            button.connect("clicked", save)
            update_button()
            dialog.present(page)

        def open_folder(button):
            def fail():
                alert = Adw.AlertDialog(heading="Couldn’t open fonts folder",
                                        body="The fonts folder could not be opened.")
                alert.add_response("close", "Close")
                alert.set_default_response("close")
                alert.set_close_response("close")
                alert.present(page)

            def launched(_source, result):
                try:
                    Gio.AppInfo.launch_default_for_uri_finish(result)
                except GLib.Error:
                    fail()

            try:
                folder.mkdir(parents=True, exist_ok=True)
                Gio.AppInfo.launch_default_for_uri_async(
                    folder.as_uri(), button.get_display().get_app_launch_context(), None, launched)
            except (OSError, ValueError, GLib.Error):
                fail()

        system = Path("/usr/share/fonts")
        added = Path("/usr/local/share/fonts")
        owner_roots = [root for root in roots if root not in (system, added)]
        ordered = (*owner_roots, added, *sorted(groups.keys() - roots.keys()), system)
        rendered = []
        for root in ordered:
            if root not in groups and root != folder:
                continue
            families = groups.get(root, {})
            group = Adw.PreferencesGroup(title=roots.get(root, str(root)))
            if root == folder:
                open_button = Gtk.Button(label="Open fonts folder", valign=Gtk.Align.CENTER)
                open_button.connect("clicked", open_folder)
                group.set_header_suffix(open_button)
            entries = []
            empty = None

            def add_row(row):
                group.add(row)
                if row.get_index() == 0:
                    # The shell should enter the first row, not the group's list box.
                    row.get_parent().set_focusable(False)

            def add_family(family):
                styles, folders = families[family]
                row = Adw.ActionRow(title=_display_family_name(family), use_markup=False,
                                    activatable=True, focusable=True)
                row.connect("activated", lambda _row, name=family, styles=styles, folders=folders:
                            open_detail(name, styles, folders))
                row.set_tooltip_text("\n".join(str(path) for path in sorted(folders)))
                preview = Gtk.Label(label="Aa Bb Cc — The quick brown fox", use_markup=False)
                attributes = Pango.AttrList()
                attributes.insert(Pango.attr_family_new(family))
                preview.set_attributes(attributes)
                row.add_suffix(preview)
                count = len(styles)
                description = f"{count} {'style' if count == 1 else 'styles'}" if count else "0 named styles"
                label = Gtk.Label(label=description)
                label.add_css_class("dim-label")
                row.add_suffix(label)
                badge = Gtk.Label(label="In use")
                badge.add_css_class("dim-label")
                badge.set_visible(family == active["family"])
                row.add_suffix(badge)
                badges.append((family, badge))
                add_row(row)
                return row

            if not families and root == folder:
                empty = Adw.ActionRow(
                    title="No fonts added yet",
                    subtitle=f"Copy .ttf or .otf files into {folder_text} — they appear here the next time you open this page.",
                    use_markup=False, activatable=False, focusable=True,
                )
                add_row(empty)
            folder_map = {family: value[1] for family, value in families.items()}
            family_rows = ([(name, ()) for name in sorted(families, key=lambda name: (name.casefold(), name))]
                           if root == folder else _family_rows(families, folder_map))
            for title, members in family_rows:
                if not members:
                    entries.append((None, [(title, add_family(title))], None))
                    continue
                header = Adw.ActionRow(title=title, use_markup=False, activatable=True, focusable=True)
                label = Gtk.Label(label=f"{len(members)} families")
                label.add_css_class("dim-label")
                header.add_suffix(label)
                chevron = Gtk.Image.new_from_icon_name("pan-down-symbolic")
                header.add_suffix(chevron)
                add_row(header)
                children = [(member, add_family(member)) for member in members]
                state = {"open": False}
                for _, child in children:
                    child.set_visible(False)

                def toggle(_row, children=children, chevron=chevron, state=state):
                    if search.get_text().strip():
                        return
                    state["open"] = not state["open"]
                    chevron.set_from_icon_name("pan-up-symbolic" if state["open"] else "pan-down-symbolic")
                    for _, child in children:
                        child.set_visible(state["open"])

                header.connect("activated", toggle)
                entries.append((header, children, state))
            page.add(group)
            rendered.append((group, entries, empty))

        no_match = Adw.PreferencesGroup()
        no_match_row = Adw.ActionRow(use_markup=False, activatable=False, focusable=True)
        no_match.add(no_match_row)
        no_match_row.get_parent().set_focusable(False)
        page.add(no_match)
        no_match.set_visible(False)

        def filter_fonts(entry):
            query_text = entry.get_text().strip()
            query = query_text.casefold()
            total = 0
            for group, entries, empty in rendered:
                group_matches = 0
                if empty is not None:
                    empty.set_visible(not query)
                for header, children, state in entries:
                    matches = 0
                    for family, child in children:
                        match = query in family.casefold() or query in _display_family_name(family).casefold()
                        matches += int(match)
                        child.set_visible(match if query else (state["open"] if state is not None else True))
                    if header is not None:
                        header.set_visible(not query or bool(matches))
                    group_matches += matches
                total += group_matches
                group.set_visible(not query or bool(group_matches))
            no_match_row.set_title(f"No fonts match '{query_text}'")
            no_match.set_visible(bool(query) and not total)

        search.connect("search-changed", filter_fonts)
        filter_fonts(search)

    def resume_refresh():
        nonlocal refresh_queued
        if refresh_queued:
            refresh_queued = False
            if page.get_mapped():
                on_map(page)

    def on_map(_page) -> None:
        nonlocal reading, refresh_queued
        if reading or saving:
            refresh_queued = True
            return
        reading = True
        load_groups = not loaded

        def read():
            groups = _fetch_font_groups() if load_groups else None
            current = (None, "11")
            try:
                appearance = _common._read_settings("appearance")
                values = appearance.get("values")
                if _common._receipt_ok(appearance) and isinstance(values, dict):
                    current = _parse_interface_font(values.get("font"))
            except RuntimeError:
                pass
            return groups, current

        def apply(result, _error):
            nonlocal reading
            groups, (family, size) = result if result is not None else (None, (None, "11"))
            active.update(family=family, size=size)
            if load_groups:
                finish(groups)
            else:
                sync_badges()
            reading = False
            resume_refresh()
            return GLib.SOURCE_REMOVE

        _common._background(GLib, read, apply)

    page.connect("map", on_map)
    return page
