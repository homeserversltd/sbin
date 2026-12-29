"""Legacy certificate refresh staff request and receipt projection."""
from __future__ import annotations

import copy
import json
import re
import sys
from dataclasses import replace
from typing import Any, Mapping, Sequence

from agathodaimon._envelope import EnvelopeError, Request, attach, read
from agathodaimon._nidus.refusal import Refusal
from agathodaimon.lib.cert_refresh import receipt as _receipt, refresh_legacy_certificate

MAX_INPUT_BYTES = 64 * 1024
EXECUTABLE_SELECTORS = {"bin", "program", "path", "script", "command"}
SECRET_MARKER = re.compile(r"tskey-", re.IGNORECASE)


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return "[REDACTED]" if SECRET_MARKER.search(value) else value
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, tuple):
        return [_scrub(item) for item in value]
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, child in value.items():
            safe_key = _scrub(key) if isinstance(key, str) else key
            result[safe_key] = _scrub(child)
        return result
    return value


def _safe_request(request: Request) -> Request:
    value = _scrub(copy.deepcopy(request.value))
    payload = _scrub(copy.deepcopy(request.payload))
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return replace(
        request,
        value=value,
        payload=payload,
        raw_envelope=raw,
        intent_id=_scrub(request.intent_id),
        transition=_scrub(request.transition),
        version=_scrub(request.version),
        timestamp=_scrub(request.timestamp),
    )


def _has_executable_selector(value: Any) -> bool:
    if isinstance(value, Mapping):
        return bool(EXECUTABLE_SELECTORS.intersection(value))
    return False


def _has_nonempty_argv(value: Any) -> bool:
    if isinstance(value, Mapping):
        return "argv" in value and value["argv"] != []
    return False


def main(argv: Sequence[str] | None = None) -> int:
    request: Request | None = None
    try:
        request = read(known_fields=("action", "operation", "state"), max_input_bytes=MAX_INPUT_BYTES)
        raw_payload = request.value.get("payload") if request.envelope and isinstance(request.value.get("payload"), Mapping) else {}
        carriers = [request.value, raw_payload]
        # Dispatch can pass extra words, but none may reach the certificate act.
        if argv:
            raise Refusal("cert-refresh-arguments-refused")
        if any(_has_executable_selector(carrier) for carrier in carriers):
            raise Refusal("cert-refresh-executable-selector-refused")
        if any(_has_nonempty_argv(carrier) for carrier in carriers):
            raise Refusal("cert-refresh-request-invalid")
        result = refresh_legacy_certificate()
    except EnvelopeError:
        result = _receipt(False, "cert-refresh-request-invalid", observed={"source": "stdin"}, attempt="read-request")
    except Refusal as error:
        result = _receipt(False, error.signal, observed={"requestRead": request is not None}, attempt="validate-request")
    except Exception:
        result = _receipt(False, "cert-refresh-operation-failed", observed={"requestRead": request is not None}, attempt="bounded-operation")
    if request is not None:
        result = attach(result, _safe_request(request))
    result = _scrub(result)
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
