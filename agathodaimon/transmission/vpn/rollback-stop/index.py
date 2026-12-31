"""Rollback using unit/start's own witness, never an earlier snapshot."""
from agathodaimon._nidus.unit import systemctl
from agathodaimon.transmission import runtime as rt



def main(argv=None):
    del argv
    request = None
    mutation_attempted = False
    try:
        request = rt.read_request(known_fields=("nativeActiveBefore", "nativeStartAttempted"))
        before = request.payload.get("nativeActiveBefore")
        attempted = request.payload.get("nativeStartAttempted")
        result = rt.receipt()
        result.update(nativeUnit=rt.NATIVE_UNIT, nativeActiveBefore=before, mutation_performed=False)
        if isinstance(before, bool):
            raise rt.TransmissionError("transmission-native-before-unavailable", "rollback-stop")
        if not isinstance(attempted, bool):
            raise rt.TransmissionError("rollback-witness-unresolved", "rollback-stop")
        if attempted is not True:
            result.update(ok=True, first_missing_signal=None, reason="native-start-not-attempted")
        elif before in ("active", "reloading", "activating", "deactivating"):
            result.update(ok=True, first_missing_signal=None, reason="native-unit-already-active-or-transitioning")
        elif before in ("inactive", "failed"):
            mutation_attempted = True
            stopped = systemctl("stop", rt.NATIVE_UNIT,
                                runner=lambda argv: rt.run(["/usr/bin/systemctl", *argv[1:]],
                                                           timeout=180, step="rollback-native-stop"))
            result["mutation_performed"] = True
            state = rt.unit_state(rt.NATIVE_UNIT, step="rollback-readback")
            result["nativeState"] = state
            if stopped.returncode != 0 or state != "inactive":
                raise rt.TransmissionError("transmission-rollback-stop-failed", "rollback-stop", {"nativeState": state, "mutation_performed": True})
            result.update(ok=True, first_missing_signal=None)
        else:
            raise rt.TransmissionError("transmission-native-before-unavailable", "rollback-stop")
    except Exception as failure:
        result = rt.failure_receipt(failure)
        if mutation_attempted:
            result["mutation_performed"] = True
            result["mutationOutcome"] = "unknown"
    return rt.print_receipt(rt.finish(result, request), "transmission/vpn/rollback-stop")
