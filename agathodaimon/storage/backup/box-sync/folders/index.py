"""Read or replace the folders this box has selected for NAS collection."""
from contextlib import contextmanager
import fcntl
from importlib import import_module
import json
import os
from pathlib import Path
import re
import stat
import time

from agathodaimon._envelope import attach, read
from agathodaimon._nidus import json_splice
from agathodaimon._nidus.lock import HouseholdConfigLockUnavailable, household_config_held
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.write import atomic_replace

_home = import_module("agathodaimon.storage.backup.local-folders.list.index")
_LOCK = "/run/lock/box-sync-config.lock"


def _destination():
    try:
        info = json.loads(appliance_runtime_path("ruyi").read_text(encoding="utf-8"))
        mac = info.get("self", {}).get("mac")
        if isinstance(mac, str) and re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac):
            return f"/mnt/nas/boxes/{mac.lower().replace(':', '-')}"
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return None


def _is_linked(root):
    # Only the sealed file's metadata is needed; never open or export it here.
    try:
        return stat.S_ISREG((root / "vault/.keys/backup_pair.key").lstat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _result(signal="none", *, folders=None, changed=False, error=None, linked=False):
    folders = [] if folders is None else folders
    result = {"ok": signal == "none", "root": _home.HOME,
              "folders": folders, "fullPaths": [_home.full_path(path) for path in folders],
              "firstMissingSignal": signal,
              "mutationPerformed": changed}
    if result["ok"]:
        result["linked"] = linked
        result["destination"] = _destination()
    if error is not None:
        result["error"] = error
    return result


def _read_config(parent_fd, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent_fd), "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("household config is not a regular file")
        raw = handle.read().decode("utf-8")
    return raw, json_splice.load(raw), metadata


def _selection(document):
    backups = document.get("backups", {})
    if not isinstance(backups, dict):
        raise ValueError("backups is not an object")
    selection = backups.get("box_sync", {})
    if not isinstance(selection, dict):
        raise ValueError("box_sync is not an object")
    return selection


def _get():
    root = _home.checked_runtime_root()
    path = appliance_runtime_path("config")
    with _home.open_directory(path.parent) as parent_fd:
        _, document, _ = _read_config(parent_fd, path.name)
    folders = _selection(document).get("folders", [])
    if not isinstance(folders, list) or any(not _home.relative_parts(path) for path in folders):
        raise ValueError("stored folders are invalid")
    return _result(folders=folders, linked=_is_linked(root))


def _validated_folders(folders):
    entries = {}
    for path in folders:
        parts = _home.requested_parts(path)
        if not parts:
            raise _home.FolderError("path-invalid")
        entries.setdefault("/".join(parts), parts)
    if entries:
        with _home.open_directory(_home.checked_runtime_root() / _home.HOME.lstrip("/")) as root_fd:
            device = os.fstat(root_fd).st_dev
            for parts in entries.values():
                with _home.open_beneath(root_fd, parts, device):
                    pass
    return list(entries)


@contextmanager
def _box_lock():
    path = _home.checked_runtime_root() / _LOCK.lstrip("/")
    with _home.open_directory(path.parent) as parent_fd:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fd = os.open(path.name, flags, 0o600, dir_fd=parent_fd)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("box-sync lock is not a regular file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _splice_folders(raw, folders):
    rendered = json.dumps(folders)
    start = 0
    for key, value in (("backups", '{"box_sync":{"folders":' + rendered + '}}'),
                       ("box_sync", '{"folders":' + rendered + '}'),
                       ("folders", rendered)):
        start, end, members = json_splice.object_members(raw, start)
        if key not in members:
            return json_splice.insert_member(raw, start, end, key, value)
        start, end = members[key]
    return raw[:start] + rendered + raw[end:]


def _set(folders):
    started = time.monotonic()
    try:
        selected = _validated_folders(folders)
    except _home.FolderError:
        return _result("box-sync-folders-path-invalid")
    changed = False
    try:
        root = _home.checked_runtime_root()
        path = appliance_runtime_path("config")
        # Take the feature lock first, then the lock shared by config writers.
        with _box_lock(), household_config_held(), _home.open_directory(path.parent) as parent_fd:
            raw, document, metadata = _read_config(parent_fd, path.name)
            if _selection(document).get("folders") != selected:
                data = _splice_folders(raw, selected).encode("utf-8")
                # Keep both temporary and destination names in the directory we opened.
                target = Path(f"/proc/self/fd/{parent_fd}") / path.name
                atomic_replace(target, data, stat.S_IMODE(metadata.st_mode),
                               (metadata.st_uid, metadata.st_gid))
                changed = True
                os.fsync(parent_fd)
        linked = _is_linked(root)
    except HouseholdConfigLockUnavailable:
        return _result("box-sync-folders-unavailable", changed=changed,
                       error="household-config-lock-unavailable")
    except (OSError, ValueError, RecursionError, _home.FolderError):
        return _result("box-sync-folders-unavailable", changed=changed)

    from agathodaimon._deed import send
    # Hyalos projects the bounded target label; keep only the selection count.
    offered = send("box-sync", "folders-set", True, target=f"count-{len(selected)}",
                   outcome="changed" if changed else "kept",
                   duration_ms=int((time.monotonic() - started) * 1000))
    if not offered:
        # The config is already committed; report the failed offer, not a rollback.
        return _result("box-sync-folders-unavailable", folders=selected, changed=changed,
                       error="hyalos-deed-unavailable")
    return _result(folders=selected, changed=changed, linked=linked)


def _dispatch(payload):
    action = payload.get("action", "get")
    if action == "get":
        return _get()
    if action == "set" and isinstance(payload.get("folders"), list):
        return _set(payload["folders"])
    return _result("box-sync-folders-request-invalid")


def main(argv=None):
    try:
        request = read(known_fields=("action", "folders"))
    except (ValueError, RecursionError):
        result = _result("box-sync-folders-request-invalid")
    else:
        source = request.value.get("payload") if request.envelope else None
        try:
            result = (_result("box-sync-folders-request-invalid")
                      if source is not None and not isinstance(source, dict)
                      else _dispatch(request.payload))
        except (OSError, ValueError, RecursionError, _home.FolderError):
            result = _result("box-sync-folders-unavailable")
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
