"""Open a registered settings plug alone in the owner's session."""
import importlib
import json

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.lib.gtk_plug_registry import discover_plugs
from agathodaimon._nidus.receipt_fields import nullable_signal

shared = importlib.import_module("agathodaimon.settings.gtk-settings-shell._shared")


def main(argv=None):
    request = None
    try:
        request = read(known_fields=("id",))
        ident = request.payload.get("id")
        if (not isinstance(ident, str) or not ident or
                not ident.replace("-", "").replace("_", "").isalnum()):
            raise shared.FaceError("settings-shell-plug-unknown")
        try:
            registry = discover_plugs()
        except Exception:
            raise shared.FaceError("settings-shell-plug-registry-unavailable")
        if ident not in registry:
            raise shared.FaceError("settings-shell-plug-unknown")
        # The shell's private options travel in the declared args payload.
        result = shared.launch([shared.CLI, "gui/shell", json.dumps({"args": ["--standalone-plug", ident]})])
    except (EnvelopeError, shared.FaceError) as error:
        result = {"ok": False, "launched": False,
                  "first_missing_signal": nullable_signal(getattr(error, "signal", str(error)))}
    if request is not None:
        result = attach(result, request)
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
