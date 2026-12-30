"""Legacy empty-read / paired-set alias for update module-mode acts."""
from agathodaimon import _envelope
from agathodaimon.update import _module_mode as _shared


def __getattr__(name):
    return getattr(_shared, name)


def main(argv=None):
    try:
        request = _envelope.read()
    except (_envelope.EnvelopeError, UnicodeError, RecursionError):
        result = _shared._receipt(ok=False, signal=_shared._PREFIX + "arguments-invalid")
        return _shared._emit(result)
    payload = request.value.get("payload") if request.envelope else request.value
    result = _shared._dispatch(payload)
    return _shared._emit(result)


if __name__ == "__main__":
    raise SystemExit(main())
