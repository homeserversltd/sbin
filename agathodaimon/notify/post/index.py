"""Post one complete notification through the local Caduceus door."""
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from agathodaimon import _envelope
from agathodaimon._load_trace import _caduceus_base_url
from agathodaimon._nidus.receipt_fields import nullable_signal



def _emit(value, band):
    if band is not None:
        from agathodaimon._nidus.receipt import stamp_receipt

        value = stamp_receipt(value, band)
    print(json.dumps(value))
    return 0 if value.get("ok") is True else 1


def _failure(signal, band):
    return _emit({"ok": False, "first_missing_signal": nullable_signal(signal)}, band)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post(url, body):
    request = Request(url, data=json.dumps(body).encode(), method="POST", headers={"Accept": "application/json", "Content-Type": "application/json"})
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def main(argv=None, *, band: str | None = None):
    try:
        request = _envelope.read()
        # The legacy package caller sends the notice row itself, including its
        # optional fields; the downstream notification door validates that row.
        value = request.value.get("payload") if request.envelope else request.value
        row = value.get("notification", value) if isinstance(value, dict) else None
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k].strip() for k in ("id", "kind", "title")) or row.get("color") not in ("red", "amber", "blue", "none"):
            return _failure("notify-row-invalid", band)
    except ValueError:
        return _failure("notify-row-invalid", band)
    try:
        root = Path(os.environ.get("CADUCEUS_ROOT", "/"))
        previous = os.environ.get("AGATHODAIMON_SCRATCH_ROOT")
        try:
            if root != Path("/"):
                os.environ["AGATHODAIMON_SCRATCH_ROOT"] = str(root)
            else:
                os.environ.pop("AGATHODAIMON_SCRATCH_ROOT", None)
            base = _caduceus_base_url()
        finally:
            if previous is None:
                os.environ.pop("AGATHODAIMON_SCRATCH_ROOT", None)
            else:
                os.environ["AGATHODAIMON_SCRATCH_ROOT"] = previous
        try:
            result = _post(base + "/api/v1/notifications", {"schema": "caduceus.notifications.v1", "notification": row})
        except HTTPError as error:
            if error.code in (404, 405, 501):
                return _failure("notify-door-absent", band)
            try:
                result = json.load(error)
            except (ValueError, OSError, UnicodeError):
                return _failure("notify-door-unavailable", band)
            if not isinstance(result, dict) or result.get("ok") is not False:
                return _failure("notify-door-unavailable", band)
        if not isinstance(result, dict):
            return _failure("notify-door-unavailable", band)
        return _emit(result, band)
    except (OSError, KeyError, TypeError, ValueError, URLError):
        return _failure("notify-post-unavailable", band)
