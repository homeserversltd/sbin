"""Observe the household Harmonia safe-module list."""
from agathodaimon import _envelope
from agathodaimon.update import _module_mode as _shared


def main(argv=None):
    try:
        request = _envelope.read()
    except (_envelope.EnvelopeError, UnicodeError, RecursionError):
        result = _shared._receipt(ok=False, signal=_shared._PREFIX + "arguments-invalid")
        return _shared._emit(result, offer_refusal_deed=False)
    payload = request.value.get("payload") if request.envelope else request.value
    result = _shared._dispatch(payload, strict_empty=True)
    return _shared._emit(result, offer_refusal_deed=False)


if __name__ == "__main__":
    raise SystemExit(main())
