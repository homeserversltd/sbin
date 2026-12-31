"""Read default-apps settings through the owner's platform."""
import json
from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings import _programs
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read(known_fields=())
        answer = _programs.read_programs()
        rows = answer["rows"]
        result = {
            "ok": True,
            "values": {row: rows[row]["value"] for row in _programs.ROWS},
            "options": {row: rows[row]["options"] for row in _programs.ROWS if rows[row]["options"]},
            "details": {row: rows[row]["details"] for row in _programs.ROWS},
            "applications": answer["applications"],
            "native_tool": _programs.native_tool(),
            "mutation_performed": False,
        }
        result = attach(result, request)
    except (EnvelopeError, ValueError) as error:
        result = {"ok": False, "first_missing_signal": nullable_signal(str(error)), "mutation_performed": False}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("ok") else 1
