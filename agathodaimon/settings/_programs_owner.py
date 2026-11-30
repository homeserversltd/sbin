"""GIO discovery helper; invoked in the owner's session with JSON on stdin."""
import json
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio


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


def fits(app, category):
    info = desktop(app)
    if not info:
        return False
    categories = (info.get_categories() or "").split(";")
    return not category or category in categories or info.get_string("X-Homeserver-Staff") == "default-apps"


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
        app_id = app.get_id() if app else None
        kinds = spec["kinds"]
        if kinds is None:
            if registered is None:
                registered = sorted(Gio.content_types_get_registered())
            kinds = [kind for kind in registered if kind.startswith(spec["family"])][:64]
        supported = set(app.get_supported_types() or ()) if app else set()
        differs = sum(1 for kind in kinds if kind != primary and kind in supported
                      and (lambda other: (other.get_id() if other else None) != app_id)(current(kind)))
        if row == "terminal":
            candidates = [item for item in all_apps if item.should_show() and fits(item, spec["category"])]
        else:
            candidates = [item for item in Gio.AppInfo.get_recommended_for_type(primary)
                          if fits(item, spec["category"])]
        if app and all(candidate.get_id() != app_id for candidate in candidates):
            candidates.append(app)
        options = []
        seen = set()
        for candidate in candidates:
            item = entry(candidate)
            if not item["value"] or not item["label"] or item["value"] in seen:
                continue
            seen.add(item["value"])
            item["fit"] = fits(candidate, spec["category"])
            options.append(item)
        options.sort(key=lambda item: (not item["fit"], item["label"].casefold(), item["value"]))
        line = spec.get("line", [])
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
                                   "fell_back_from": fallen}}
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
