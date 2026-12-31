"""Read Transmission onness until on or deadline_seconds expires."""
import time
from agathodaimon.transmission import runtime as rt



def main(argv=None):
    del argv
    request = None
    try:
        request = rt.read_request(known_fields=("provider", "deadline_seconds"), declared_flags=("vpn",))
        seconds = request.payload.get("deadline_seconds", 180)
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 < seconds <= 180:
            raise rt.TransmissionError("transmission-onness-deadline-invalid", "onness")
        options, providers = rt.resolve_vpn(request)
        provider = options["provider"]
        result = rt.receipt(provider)
        deadline = time.monotonic() + seconds
        while True:
            latest = rt.status_read(provider, providers)
            result["onness"] = {key: latest.get(key) for key in ("on", "conditions", "forwardPort", "peerPort", "rpcPort", "first_missing_signal")}
            if latest.get("ok") is True and latest.get("on") is True:
                result.update(ok=True, first_missing_signal=None, mutation_performed=False)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.update(ok=False, first_missing_signal="transmission-onness-not-confirmed", failedStep="onness", mutation_performed=False)
                break
            time.sleep(min(1, remaining))
    except Exception as failure:
        result = rt.failure_receipt(failure)
    result = rt.finish(result, request)
    if rt._journal_stdout():
        return 0 if result.get("ok") is True else 1
    return rt.print_receipt(result, "transmission/onness")
