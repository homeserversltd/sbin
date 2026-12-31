"""Envelope adapters for the two fixed bucket-item acts."""
import json

from agathodaimon import _envelope
from agathodaimon.storage.backup.backblaze import shared
from agathodaimon._nidus.receipt_fields import nullable_signal


def run(act, request):
    prefix = "backblaze-bucket-items-" + act
    metadata = {key: request.payload[key] for key in ("bucket", "path", "expected") if key in request.payload}
    metadata["op"] = act
    result = shared.main_for("bucket-items", {"actuator": "backblaze-bucket-items", "metadata": metadata}, True, deed_verb=prefix)
    if result.get("ok"):
        result["first_missing_signal"] = None
    else:
        signals = {
            "bucket-invalid": "bucket-invalid",
            "bucket-not-configured": "bucket-not-configured",
            "item-path-invalid": "path-invalid",
            "config-update-active": "config-update-active",
            "bucket-run-active": "bucket-run-active",
            "bucket changed; refresh before saving": "expected-mismatch",
        }
        result["first_missing_signal"] = nullable_signal(prefix + "-" + signals.get(result.get("reason"), "unavailable"))
    return _envelope.attach(result, request)


def finish(act, receipt):
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if receipt.get("ok") else 1
