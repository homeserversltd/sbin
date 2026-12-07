"""Switch the default Hermes profile to the local brain or restore it."""
from __future__ import annotations

import time
from typing import Any

from agathodaimon import _envelope
from agathodaimon._deed import send
from agathodaimon.hermes.model import _common
from agathodaimon.lib.receipts.index import emit


def main(arguments=None):
    started = time.monotonic()
    receipt: dict[str, Any] = dict(_common.model_facts({}), ok=False, mutationPerformed=False,
                                   gateway_restarted=False, attempt={"attempted": False})
    try:
        payload = _envelope.read_fields("use_local_brain", "restart_gateway", quiet_on_tty=True).payload
        use_local_brain = payload.get("use_local_brain")
        restart_gateway = payload.get("restart_gateway", True)
        if not isinstance(use_local_brain, bool) or not isinstance(restart_gateway, bool):
            raise _envelope.EnvelopeError("expected booleans")
    except (_envelope.EnvelopeError, RecursionError):
        return emit(dict(receipt, firstMissingSignal="hermes-local-brain-input-invalid"))

    try:
        signal = _common.set_state(_common.root(), use_local_brain, restart_gateway, receipt)
    except _common.STATE_ERRORS:
        signal = "hermes-local-brain-write-failed"
    receipt.update(ok=signal == "none", firstMissingSignal=signal)
    if receipt["attempt"]["attempted"]:
        send("sbin", "hermes-local-brain-set", receipt["ok"], target="hermes-local-brain",
             duration_ms=int((time.monotonic() - started) * 1000), signal=receipt["firstMissingSignal"])
    return emit(receipt)
