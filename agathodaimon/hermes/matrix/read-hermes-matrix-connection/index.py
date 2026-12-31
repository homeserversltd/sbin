"""Read the default Hermes profile's Matrix posture without exposing credentials."""
from agathodaimon import _envelope
from agathodaimon.hermes.matrix import _common
from agathodaimon._nidus.receipt import emit


def main(arguments=None):
    try:
        _envelope.read(quiet_on_tty=True)
        state = _common.read_state(_common.root())
    except (OSError, ValueError, RecursionError):
        return emit(dict(_common.empty_read_state(), ok=False, first_missing_signal="hermes-matrix-read-failed"))
    return emit(dict(state, ok=True, first_missing_signal=None))