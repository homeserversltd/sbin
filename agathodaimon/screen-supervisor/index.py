"""Receipt-bearing staff entry for the long-running Sway supervisor."""
import contextlib
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys

from agathodaimon import _envelope
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = _envelope.read(known_fields=("action", "args"), quiet_on_tty=True)
    except _envelope.EnvelopeError as error:
        cause = error.__cause__
        if isinstance(cause, OSError):
            raise cause
        if isinstance(cause, json.JSONDecodeError) and not cause.doc.strip():
            request = None
        else:
            print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(str(error))}))
            return 1
    payload = request.payload if request is not None else {}
    # This stop only runs the supervisor. Accept the old spelling without
    # using either the action field or the transition to select an act.
    if argv or payload.get("args", []) != [] or payload.get("action", "run") != "run":
        receipt = {"ok": False, "first_missing_signal": "screen-supervisor-action-invalid"}
        print(json.dumps(_envelope.attach(receipt, request) if request else receipt))
        return 1
    path = str(Path(__file__).with_name("sway-seat-screen-supervisor"))
    loader = importlib.machinery.SourceFileLoader("screen_supervisor_actuator", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise RuntimeError("screen-supervisor-loader-unavailable")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            module.main()
    except (OSError, RuntimeError) as error:
        receipt = {"ok": False, "first_missing_signal": nullable_signal(str(error))}
        print(json.dumps(_envelope.attach(receipt, request) if request else receipt))
        return 1
    except SystemExit as error:
        if error.code not in (None, 0):
            receipt = {"ok": False, "first_missing_signal": nullable_signal(str(error.code))}
            print(json.dumps(_envelope.attach(receipt, request) if request else receipt))
            return 1
    receipt = {"ok": True, "first_missing_signal": None}
    print(json.dumps(_envelope.attach(receipt, request) if request else receipt))
    return 0
