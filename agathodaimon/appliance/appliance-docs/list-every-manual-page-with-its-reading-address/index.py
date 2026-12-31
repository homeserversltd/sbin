"""List the current appliance profile's manual pages and their reading addresses."""
import heapq
import json
import os
import re

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon.carapace import normalize_profile
from agathodaimon._nidus.receipt_fields import nullable_signal


_SEGMENT = re.compile(r"[A-Za-z0-9._-]+\Z")
_PROFILE = re.compile(r"[a-z0-9]+\Z")


def _keys(directory, prefix=""):
    with os.scandir(directory) as entries:
        for entry in entries:
            name = entry.name
            if name in (".", "..") or not _SEGMENT.fullmatch(name):
                continue
            key = prefix + name
            if entry.is_dir(follow_symlinks=False):
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                child = os.open(name, flags, dir_fd=directory)
                try:
                    yield from _keys(child, key + "/")
                finally:
                    os.close(child)
            elif name.endswith(".md") and entry.is_file(follow_symlinks=False):
                yield key


def collect():
    result = {"ok": False, "front": None, "pages": [],
              "first_missing_signal": "manual-profile-unknown", "mutation_performed": False}
    try:
        profile = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
        name = profile.get("profile") if isinstance(profile, dict) else None
        name = normalize_profile(name.strip()) if isinstance(name, str) else None
        if not name or not _PROFILE.fullmatch(name):
            return result
    except (OSError, UnicodeError, ValueError):
        return result

    seat = appliance_runtime_path("seats") / "carapace" / (name + ".json")
    try:
        data = json.loads(seat.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return result
    except (OSError, UnicodeError, ValueError):
        result["first_missing_signal"] = "manual-front-undeclared"
        return result
    front = data.get("manual_front") if isinstance(data, dict) else None
    if not isinstance(front, str) or not front.endswith("/"):
        result["first_missing_signal"] = "manual-front-undeclared"
        return result
    result["front"] = front
    result["first_missing_signal"] = "manual-root-unavailable"
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(runtime_root(), flags)
        try:
            for part in ("opt", "docs", "docs"):
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            keys = heapq.nsmallest(
                512,
                (key for key in _keys(directory)
                 if key.split("/", 1)[0] not in ("homeserver", "homesi", "hometv")
                 or key.split("/", 1)[0] == name),
            )
        finally:
            os.close(directory)
    except OSError:
        return result
    for key in keys:
        if key == "index.md":
            address = ""
        elif key.endswith("/index.md"):
            address = key[:-len("index.md")]
        else:
            address = key[:-3] + "/"
        result["pages"].append({"page": key, "address": address, "url": front + address})
    result.update(ok=True, first_missing_signal=None)
    return result


def main(argv=None):
    try:
        request = read(known_fields=())
        result = attach(collect(), request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
