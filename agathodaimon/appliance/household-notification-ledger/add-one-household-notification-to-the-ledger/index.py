"""Post one complete notification through the local Caduceus door."""
import json
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from agathodaimon import _envelope
from agathodaimon._load_trace import _caduceus_base_url
from agathodaimon._nidus.receipt import stamp_receipt
from agathodaimon._nidus.receipt_fields import nullable_signal


_BAND = "appliance/household-notification-ledger/add-one-household-notification-to-the-ledger"


def _emit(value):
    value = stamp_receipt(value, _BAND)
    print(json.dumps(value))
    return 0 if value.get("ok") is True else 1


def _failure(signal):
    return _emit({"ok": False, "first_missing_signal": nullable_signal(signal)})


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post(url, body):
    request = Request(url, data=json.dumps(body).encode(), method="POST", headers={"Accept": "application/json", "Content-Type": "application/json"})
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def main(argv=None):
    try:
        request = _envelope.read()
        value = request.value.get("payload") if request.envelope else request.value
        row = value.get("notification") if isinstance(value, dict) else None
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k].strip() for k in ("id", "kind", "title")) or row.get("color") not in ("red", "amber", "blue", "none"):
            return _failure("notify-row-invalid")
    except ValueError:
        return _failure("notify-row-invalid")
    try:
        base = _caduceus_base_url()
        try:
            result = _post(base + "/api/v1/notifications", {"schema": "caduceus.notifications.v1", "notification": row})
        except HTTPError as error:
            if error.code in (404, 405, 501):
                return _failure("notify-door-absent")
            try:
                result = json.load(error)
            except (ValueError, OSError, UnicodeError):
                return _failure("notify-door-unavailable")
            if not isinstance(result, dict) or result.get("ok") is not False:
                return _failure("notify-door-unavailable")
        if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
            return _failure("notify-door-unavailable")
        # Carry the notification outcome, not the inner door's receipt envelope.
        payload = {"ok": result["ok"]}
        for field in ("id", "state", "first_missing_signal", "firstMissingSignal"):
            if field in result:
                payload[field] = result[field]
        if result.get("forwarded") is True:
            payload["forwarded"] = True
        return _emit(payload)
    except (OSError, KeyError, TypeError, ValueError, URLError):
        return _failure("notify-post-unavailable")


if __name__ == "__main__":
    raise SystemExit(main())
