"""Legacy selector alias for box-sync folder selection acts."""
from importlib import import_module
import json

from agathodaimon._envelope import attach, read

_folders = import_module("agathodaimon.storage.backup.box-sync._folders")
# Existing box-sync push/link callers import these names from this module.
_home = _folders._home
_read_config = _folders._read_config
_selection = _folders._selection


def __getattr__(name):
    return getattr(_folders, name)


def main(argv=None):
    try:
        request = read(known_fields=("action", "folders"))
    except (ValueError, RecursionError):
        result = _folders._result("box-sync-folders-request-invalid")
    else:
        source = request.value.get("payload") if request.envelope else None
        try:
            result = (_folders._result("box-sync-folders-request-invalid")
                      if source is not None and not isinstance(source, dict)
                      else _folders._dispatch(request.payload))
        except (OSError, ValueError, RecursionError, _home.FolderError):
            result = _folders._result("box-sync-folders-unavailable")
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
