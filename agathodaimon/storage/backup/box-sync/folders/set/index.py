"""Replace the folders selected for box-sync."""
from importlib import import_module
import json

from agathodaimon._envelope import attach, read

_folders = import_module("agathodaimon.storage.backup.box-sync._folders")


def main(argv=None):
    try:
        request = read(known_fields=("folders",))
    except (ValueError, RecursionError):
        result = _folders._result("box-sync-folders-request-invalid")
    else:
        source = request.value.get("payload") if request.envelope else None
        payload = request.payload
        try:
            if source is not None and not isinstance(source, dict):
                result = _folders._result("box-sync-folders-request-invalid")
            elif not isinstance(payload.get("folders"), list):
                result = _folders._result("box-sync-folders-request-invalid")
            else:
                result = _folders._set(payload["folders"])
        except (OSError, ValueError, RecursionError, _folders._home.FolderError):
            result = _folders._result("box-sync-folders-unavailable")
        result = attach(result, request)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
