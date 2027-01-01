"""List the curated public folders beneath one primary NAS path."""
from __future__ import annotations

import json

from _envelope import EnvelopeError, attach, read
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon.storage.nas import runtime
from agathodaimon.storage.nas._listing import listing
from agathodaimon._nidus.receipt_fields import nullable_signal


def _blacklist():
    try:
        document = json.loads(appliance_runtime_path("config").read_text(encoding="utf-8"))
        for key in ("tabs", "upload", "data", "blacklist"):
            document = document[key]
        return [entry for entry in document if isinstance(entry, str)] if isinstance(document, list) else []
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return []


def public_listing(path):
    blocked = _blacklist()
    mountpoint = runtime._role_info("primary")["mountpoint"]

    def blacklisted(relative):
        display = mountpoint + ("/" + relative if relative else "")
        return any(display == entry or display.startswith(entry.rstrip("/") + "/") for entry in blocked)

    result = listing(path, blacklisted=blacklisted)
    if not result["ok"]:
        return result
    folders = []
    for name in result["folders"]:
        relative = path + "/" + name if path else name
        child = listing(relative, blacklisted=blacklisted, first_only=True)
        if not child["ok"]:
            result.update(ok=False, folders=[], truncated=False, first_missing_signal=nullable_signal(child.get("first_missing_signal")) or "agathodaimon-nas-list-unavailable")
            return result
        folders.append({"name": name, "hasChildren": bool(child["folders"])})
    result["folders"] = folders
    return result


def main(argv=None):
    del argv
    request = None
    try:
        request = read(known_fields=("path",))
        result = public_listing(request.payload.get("path", ""))
    except (EnvelopeError, ValueError, UnicodeError):
        result = {"ok": False, "path": None, "folders": [], "truncated": False,
                  "first_missing_signal": "agathodaimon-nas-request-invalid"}
    if request is not None:
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
