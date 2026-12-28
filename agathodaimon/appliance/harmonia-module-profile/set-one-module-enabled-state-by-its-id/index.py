"""Change one Harmonia module's enabled state through its envelope."""
import json

from agathodaimon import _envelope
from agathodaimon.lib.harmonia_band._module_toggle import toggle


def main(argv=None):
    try:
        payload = _envelope.read_fields("id", "state").payload
    except _envelope.EnvelopeError:
        payload = {}
    module, state = payload.get("id"), payload.get("state")
    if (not isinstance(module, str) or not isinstance(state, str) or module == "list"
            or module.startswith("-") or state not in ("on", "off")):
        print(json.dumps({"ok": False, "firstMissingSignal": "agathodaimon-update-module-toggle-arguments-invalid",
                          "mutationPerformed": False}))
        return 2
    value = toggle(module, state)
    print(json.dumps(value, sort_keys=True))
    return 0 if value["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
