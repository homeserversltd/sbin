"""Read SSH exposure status without changing it."""
import json

from agathodaimon._envelope import EnvelopeError, attach, read
from agathodaimon.settings.ssh import _acts as ssh
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    try:
        request = read()
    except EnvelopeError as error:
        print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(str(error))}, sort_keys=True))
        return 1
    receipt = attach(ssh.status(), request)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["ok"] else 1
