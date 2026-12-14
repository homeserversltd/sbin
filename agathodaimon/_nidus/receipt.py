from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from typing import Any

from agathodaimon import _load_trace


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def emit(receipt: dict[str, Any]) -> int:
    receipt = _load_trace.enrich_reply(receipt)
    receipt.setdefault("ok", True)
    receipt.setdefault("timestamp", now_iso())
    receipt.setdefault("host", socket.gethostname())
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt.get("ok") else 1
