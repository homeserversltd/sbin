"""GIO discovery helper; invoked in the owner's session with JSON on stdin."""
import json
import os
import sys
from pathlib import Path

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib


def icon(app):
    value = app.get_icon() if app else None
    if isinstance(value, Gio.ThemedIcon):
        names = value.get_names()
        return names[0] if names else None
    if isinstance(value, Gio.FileIcon):
        path = value.get_file().get_path()
        return path if path and path.startswith("/") else None
    return None


def entry(app):
    description = app.get_description()
    return {"value": app.get_id(), "label": app.get_display_name(), "icon": icon(app),
            "comment": " ".join(description.splitlines()).strip() or None if description else None}


def load(desktop_id):
    try:
        return Gio.DesktopAppInfo.new(desktop_id)
    except TypeError:
        # PyGObject raises when this constructor returns NULL.
        return None


def desktop(app):
    return load(app.get_id()) if app and app.get_id() else None


def fits(app, category, *, allow_staff=True):
    info = desktop(app)
    if not info:
        return False
    return (not category or has_category(info, category)
            or (allow_staff and info.get_string("X-Homeserver-Staff") == "default-apps"))


def has_category(info, category):
    return category in (info.get_categories() or "").split(";")


def has_added_association(app, kind):
    config = GLib.KeyFile.new()
    try:
        config.load_from_file(str(Path(GLib.get_user_config_dir()) / "mimeapps.list"), GLib.KeyFileFlags.NONE)
        return app.get_id() in config.get_string_list("Added Associations", kind)
    except GLib.Error:
        return False


def explicit_source(app, kind, line):
    desktop_id = app.get_id()
    if not desktop_id:
        return None
    if desktop_id in line:
        return "user_config"
    # GIO supplies the effective app. Check exact defaults in its XDG search
    # locations only to distinguish an explicit choice from MIME inheritance.
    desktops = [name.lower() for name in os.environ.get("XDG_CURRENT_DESKTOP", "").split(":")
                if name and "/" not in name]
    names = [f"{name}-mimeapps.list" for name in desktops] + ["mimeapps.list"]
    tiers = (
        ("user_config", (Path(GLib.get_user_config_dir()),)),
        ("system_config", (Path(path) for path in GLib.get_system_config_dirs())),
        ("user_data", (Path(GLib.get_user_data_dir()) / "applications",)),
        ("system_data", (Path(path) / "applications" for path in GLib.get_system_data_dirs())),
    )
    for tier, directories in tiers:
        for directory in directories:
            for name in names:
                config = GLib.KeyFile.new()
                try:
                    config.load_from_file(str(directory / name), GLib.KeyFileFlags.NONE)
                    if desktop_id in config.get_string_list("Default Applications", kind):
                        return tier
                except GLib.Error:
                    continue
    return None


def explicitly_listed(app, kind, line):
    return explicit_source(app, kind, line) is not None


def current(kind):
    return Gio.AppInfo.get_default_for_type(kind, False)


def read_rows(rows):
    all_apps = Gio.AppInfo.get_all()
    shown = [entry(app) for app in all_apps if app.get_id() and app.get_display_name() and app.should_show()]
    shown.sort(key=lambda item: (item["label"].casefold(), item["value"]))
    registered = None
    result = {}
    for row, spec in rows.items():
        primary = spec["primary"]
        app = current(primary)
        line = spec.get("line", [])
        category = spec["category"]
        if (row == "mail" and app and primary not in (app.get_supported_types() or ())
                and not fits(app, category) and not has_added_association(app, primary)):
            app = None
        allow_staff = row != "pdf_viewer"
        if row == "terminal":
            candidates = [item for item in all_apps if item.should_show() and fits(item, category)]
            if not line and not (app and explicitly_listed(app, primary, line)):
                terminals = [item for item in candidates if has_category(item, category)]
                if not terminals:
                    terminals = [item for item in all_apps if has_category(item, category)]
                preferred = {"kitty.desktop": 0, "org.kde.konsole.desktop": 1}
                app = min(terminals, default=None, key=lambda item: (
                    preferred.get(item.get_id(), 2), item.get_display_name().casefold(), item.get_id()))
        else:
            candidates = [item for item in Gio.AppInfo.get_recommended_for_type(primary)
                          if fits(item, category, allow_staff=allow_staff)]
        app_id = app.get_id() if app else None
        kinds = spec["kinds"]
        if kinds is None:
            if registered is None:
                registered = sorted(Gio.content_types_get_registered())
            kinds = [kind for kind in registered if kind.startswith(spec["family"])][:64]
        supported = set(app.get_supported_types() or ()) if app else set()
        differs = sum(1 for kind in kinds if kind != primary and kind in supported
                      and (lambda other: (other.get_id() if other else None) != app_id)(current(kind)))
        if app and all(candidate.get_id() != app_id for candidate in candidates):
            candidates.append(app)
        options = []
        seen = set()
        for candidate in candidates:
            item = entry(candidate)
            if not item["value"] or not item["label"] or item["value"] in seen:
                continue
            seen.add(item["value"])
            item["fit"] = fits(candidate, category, allow_staff=allow_staff)
            options.append(item)
        options.sort(key=lambda item: (not item["fit"], item["label"].casefold(), item["value"]))
        own = None
        fallen = None
        if len(line) >= 2:
            for desktop_id in reversed(line[1:]):
                loaded = load(desktop_id)
                if loaded:
                    own = {"value": desktop_id, "label": loaded.get_display_name(), "icon": icon(loaded)}
                    break
            if line[0] != app_id and load(line[0]) is None:
                fallen = {"value": line[0], "label": None}
        result[row] = {"value": app_id, "options": options,
                       "details": {"name": app.get_display_name() if app else None, "icon": icon(app),
                                   "agrees": differs == 0, "differs": differs, "own": own,
                                   "fell_back_from": fallen,
                                   "listed_in_user_mimeapps": bool(app_id and app_id in line),
                                   "provenance": (explicit_source(app, primary, line) or "inherited")
                                   if app_id is not None else "none"}}
    return {"rows": result, "applications": shown}


def main(request):
    op = request["op"]
    if op == "read":
        return read_rows(request["rows"])
    if op == "check":
        app = load(request["id"])
        return {"loads": bool(app), "name": app.get_display_name() if app else None,
                "icon": icon(app), "types": list(app.get_supported_types() or ()) if app else [],
                "no_display": app.get_nodisplay() if app else False,
                "ours": app.get_string("X-Homeserver-Staff") == "default-apps" if app else False}
    if op == "effective":
        answers = {}
        for kind in request["types"]:
            app = current(kind)
            answers[kind] = app.get_id() if app else None
        return {"gio": answers}
    if op == "family":
        return {"types": sorted(kind for kind in Gio.content_types_get_registered() if kind.startswith(request["prefix"]))}
    raise ValueError("unknown-operation")


if __name__ == "__main__":
    print(json.dumps(main(json.load(sys.stdin)), ensure_ascii=False))
