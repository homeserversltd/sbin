"""List one level of non-hidden directories below /home/owner."""
from contextlib import closing, contextmanager
import errno
import heapq
import json
import os
import stat

from agathodaimon._envelope import attach, read
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.receipt_fields import nullable_signal

HOME = "/home/owner"
HOUSE_FOLDERS = ("Documents", "Pictures", "Music", "Videos", "Desktop")
PAGE_LIMIT = 500
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_SIGNAL = "agathodaimon-backup-local-folders-"


class FolderError(Exception):
    """A named refusal from the guarded home-directory walk."""


def relative_parts(path):
    if not isinstance(path, str) or "\x00" in path:
        raise FolderError("path-invalid")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise FolderError("path-invalid") from None
    parts = path.split("/") if path else []
    if any(not part or part.startswith(".") for part in parts):
        raise FolderError("path-invalid")
    return parts


def requested_parts(path):
    """Normalise a typed path, not a stored folder name."""
    if not isinstance(path, str) or "\x00" in path:
        raise FolderError("path-invalid")
    path = path.strip()
    prefix = HOME + "/"
    if path == HOME:
        path = ""
    elif path.startswith(prefix):
        path = path[len(prefix):]
    elif path.startswith("/"):
        raise FolderError("path-invalid")
    # A lone slash left after the prefix is a doubled separator, not the root.
    if path != "/":
        path = path.removesuffix("/")
    parts = relative_parts(path)
    # A space still at the end of a component is part of the name, not padding.
    if any(part.endswith(" ") for part in parts):
        raise FolderError("path-invalid")
    return parts


def full_path(path):
    return f"{HOME}/{path}" if path else HOME


def checked_runtime_root():
    root = runtime_root()
    if "AGATHODAIMON_SCRATCH_ROOT" in os.environ and not str(root).strip("/"):
        raise ValueError("scratch root cannot be the live root")
    return root


def _open_child(parent, name):
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=parent)
    except OSError as error:
        if error.errno in (errno.ENOTDIR, errno.ELOOP):
            try:
                mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
            except OSError:
                pass
            else:
                if stat.S_ISLNK(mode):
                    raise FolderError("symlink") from None
        raise


@contextmanager
def open_directory(path):
    """Pin every component of an absolute directory without following links."""
    if not path.is_absolute():
        raise ValueError("directory path must be absolute")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            child = _open_child(fd, part)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_beneath(root_fd, parts, root_dev):
    """Open the components returned by relative_parts on the root's device."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                child = _open_child(fd, part)
            except (OSError, UnicodeError):
                raise FolderError("path-unavailable") from None
            os.close(fd)
            fd = child
            if os.fstat(fd).st_dev != root_dev:
                raise FolderError("cross-device")
        yield fd
    finally:
        os.close(fd)


def _eligible_names(fd, root_dev):
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name.startswith("."):
                continue
            try:
                metadata = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(metadata.st_mode) and metadata.st_dev == root_dev:
                try:
                    entry.name.encode("utf-8")
                except UnicodeEncodeError:
                    continue  # A raw byte name cannot be a wire path.
                yield entry.name


def _folder_entries(fd, path, root_dev, names):
    for name in names:
        try:
            child = _open_child(fd, name)
        except (FileNotFoundError, NotADirectoryError, FolderError):
            continue
        try:
            if os.fstat(child).st_dev != root_dev:
                continue
            with closing(_eligible_names(child, root_dev)) as children:
                has_children = next(children, None) is not None
        finally:
            os.close(child)
        child_path = f"{path}/{name}" if path else name
        yield {"name": name, "path": child_path, "hasChildren": has_children,
               "fullPath": full_path(child_path)}


def _page(fd, path, root_dev):
    names = heapq.nsmallest(PAGE_LIMIT + 1, _eligible_names(fd, root_dev))
    folders = list(_folder_entries(fd, path, root_dev, names[:PAGE_LIMIT]))
    return folders, len(names) > PAGE_LIMIT


def _result(signal, *, path=None, folders=None, truncated=False):
    return {"ok": signal == "none", "root": HOME, "path": path,
            "fullPath": None if path is None else full_path(path),
            "folders": [] if folders is None else folders, "truncated": truncated,
            "first_missing_signal": nullable_signal(signal if signal == "none" else _SIGNAL + signal)}


def _list(path, *, house):
    try:
        parts = [] if house else requested_parts(path)
        path = "/".join(parts)
        with open_directory(checked_runtime_root() / HOME.lstrip("/")) as root_fd:
            try:
                root_dev = os.fstat(root_fd).st_dev
                if house:
                    folders = list(_folder_entries(root_fd, path, root_dev, HOUSE_FOLDERS))
                    truncated = False
                else:
                    with open_beneath(root_fd, parts, root_dev) as fd:
                        folders, truncated = _page(fd, path, root_dev)
            except OSError:
                return _result("unavailable")
    except FolderError as error:
        return _result(str(error))
    except FileNotFoundError:
        return _result("root-absent")
    except (OSError, ValueError):
        return _result("unavailable")
    return _result("none", path=path, folders=folders, truncated=truncated)


def main(argv=None):
    try:
        request = read(known_fields=("path", "house"))
    except (ValueError, RecursionError):
        result = _result("request-invalid")
    else:
        source = request.value.get("payload") if request.envelope else None
        house = request.payload.get("house", False)
        if (source is not None and not isinstance(source, dict)) or not isinstance(house, bool):
            result = _result("request-invalid")
        else:
            result = _list(request.payload.get("path", ""), house=house)
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
